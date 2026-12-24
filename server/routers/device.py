"""API dành cho Agent trên máy trẻ: heartbeat, lấy policy, tải sự kiện, ACK lệnh; và xem nhật ký (NT5)."""
import logging

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from core.clock import utcnow
from core.deps import authorize_device_access, get_current_device
from core.ratelimit import client_ip, rate_limit
from core.security import decrypt_field
from database import get_db
from models import AuditLog, Device
from schemas import (AuditOut, CommandAck, CommandOut, EventBatch, EventBatchResult,
                     HeartbeatRequest, HeartbeatResponse, PolicyOut, UninstallRequest)
from services import commands as cmd_svc
from services.accounts import check_parent_password
from services.audit import write_audit
from services.devices import revoke_device, secret_aad
from services.events import ingest_events
from services.policy import effective_policy, sign_for_device, verify_at_rest
from services.ws_manager import manager

log = logging.getLogger("ogk.device")
router = APIRouter(tags=["device"])


@router.post("/heartbeat", response_model=HeartbeatResponse)
def heartbeat(body: HeartbeatRequest, device: Device = Depends(get_current_device), db: Session = Depends(get_db)):
    """Nhịp tim 60 giây của Agent.

    Agent gửi:  trạng thái + quota đã dùng + policy_version nó đang áp dụng.
    Server trả: policy_version MỚI NHẤT + danh sách lệnh đang chờ + giờ máy chủ.

    Cơ chế đồng bộ policy (đáp ứng "hiệu lực trong 60 giây"):
      - Server KHÔNG nhét cả policy vào heartbeat (tiết kiệm băng thông, heartbeat luôn nhỏ).
      - Nếu latest_policy_version != current_policy_version thì policy_outdated=True và agent gọi
        GET /policy/{device_id}. Dùng `!=` thay vì `>` để rollback phiên bản cũng được đồng bộ.
    Lệnh chờ: chỉ trả về chứ KHÔNG đánh dấu đã giao; chỉ khi agent gọi POST /commands/ack mới xóa khỏi
    hàng đợi. Nhờ vậy nếu response bị mất giữa đường, lệnh vẫn được gửi lại ở nhịp sau.
    Agent loại trùng theo `command.id` (lệnh có thể đến cả qua WebSocket lẫn heartbeat).
    """
    # IDOR: device_id trong body phải là chính thiết bị trong token
    if body.device_id != device.id:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "device_id không khớp với token")

    device.last_seen_at = utcnow()
    device.quota_used_sec = body.current_quota_used
    device.applied_policy_version = body.current_policy_version

    policy = effective_policy(db, device)
    latest = policy.version if policy else 0
    pending = cmd_svc.pending_commands(db, device.id)
    db.commit()
    return HeartbeatResponse(
        latest_policy_version=latest,
        policy_outdated=latest != body.current_policy_version,
        pending_commands=[CommandOut.model_validate(c) for c in pending],
        server_time=utcnow(),
    )


@router.get("/policy/{device_id}", response_model=PolicyOut)
def get_policy(device: Device = Depends(authorize_device_access), db: Session = Depends(get_db)):
    """Policy mới nhất + chữ ký HMAC. Quyền: chỉ thiết bị đó hoặc phụ huynh sở hữu (xem authorize_device_access)."""
    policy = effective_policy(db, device)
    if policy is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Chưa có policy")
    if device.device_secret_enc is None:
        raise HTTPException(status.HTTP_409_CONFLICT, "Thiết bị chưa ghép đôi")

    # Kiểm tra toàn vẹn dữ liệu lưu trữ trước khi phát (phát hiện sửa trực tiếp file DB)
    if not verify_at_rest(policy):
        log.critical("POLICY INTEGRITY FAILURE policy_id=%s — nghi ngờ DB bị sửa trực tiếp", policy.id)
        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, "Policy không toàn vẹn, từ chối phát")

    secret = decrypt_field(device.device_secret_enc, secret_aad(device.id))
    return PolicyOut(device_id=device.id, policy_id=policy.id, version=policy.version,
                     config=policy.config_data,
                     hmac_signature=sign_for_device(secret, device.id, policy.version, policy.config_data))


@router.post("/events", response_model=EventBatchResult)
def upload_events(batch: EventBatch, device: Device = Depends(get_current_device), db: Session = Depends(get_db)):
    """Tải lô sự kiện (tối đa 500). Gửi lại cùng một lô là an toàn: khóa trùng được bỏ qua và
    được báo trong `duplicates`; agent có thể xóa lô khỏi hàng đợi cục bộ khi nhận 200."""
    return ingest_events(db, device, batch.events)


@router.post("/commands/ack")
def ack_commands(body: CommandAck, device: Device = Depends(get_current_device), db: Session = Depends(get_db)):
    n = cmd_svc.ack_commands(db, device.id, body.command_ids)
    db.commit()
    return {"acked": n}


# Các hành động trẻ được thấy (NT5). KHÔNG gồm đăng nhập/đăng xuất, IP, xuất báo cáo của phụ huynh.
CHILD_VISIBLE_ACTIONS = ("policy.update", "command.send", "device.enroll", "device.revoke", "device.uninstall",
                         "child.data_delete", "request.create", "request.decide",
                         "task.create", "task.claim", "task.reward", "task.cancel")
_AUDIT_SCAN_CAP = 2000


def _concerns_child(entry: AuditLog, child_id: int, device_ids: set[int]) -> bool:
    """Chỉ hiện dòng liên quan tới CHÍNH đứa trẻ này: anh/chị/em cùng nhà không xem được luật/lệnh của
    nhau. Policy mặc định (child_id = None) áp cho mọi con nên ai cũng thấy."""
    v = entry.new_value if isinstance(entry.new_value, dict) else (
        entry.old_value if isinstance(entry.old_value, dict) else {})
    if "child_id" in v:
        return v["child_id"] is None or v["child_id"] == child_id
    if "device_id" in v:
        return v["device_id"] in device_ids
    return False


@router.get("/audit/device/{device_id}", response_model=list[AuditOut])
def device_audit_log(device: Device = Depends(authorize_device_access), db: Session = Depends(get_db),
                     limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)):
    """NT5 — trẻ được xem nhật ký thay đổi luật của phụ huynh (ai, lúc nào, cũ → mới), ẩn IP."""
    child = device.child
    device_ids = {d.id for d in child.devices}
    rows = db.scalars(select(AuditLog)
                      .where(AuditLog.user_id == child.parent_id, AuditLog.action.in_(CHILD_VISIBLE_ACTIONS))
                      .order_by(AuditLog.id.desc()).limit(_AUDIT_SCAN_CAP)).all()
    mine = [r for r in rows if _concerns_child(r, child.id, device_ids)][offset:offset + limit]
    return [AuditOut.model_validate(r).model_copy(update={"ip_address": None}) for r in mine]


@router.post("/devices/self/uninstall", dependencies=[Depends(rate_limit("uninstall", 10))])
async def legal_uninstall(body: UninstallRequest, request: Request, device: Device = Depends(get_current_device),
                          db: Session = Depends(get_db)):
    """F4 — Gỡ cài đặt HỢP PHÁP: trình gỡ của Agent hỏi mật khẩu phụ huynh ngay trên máy trẻ.
    Đúng mật khẩu -> server thu hồi thiết bị + ghi sự kiện gỡ (phụ huynh và trẻ đều thấy), Agent mới
    được phép tự gỡ. Sai -> dùng chung bộ đếm khóa 15 phút với màn hình đăng nhập (chống trẻ dò mật khẩu)."""
    ip, parent = client_ip(request), device.child.parent
    if not check_parent_password(db, parent, body.parent_password, ip=ip, actor_type="device",
                                 failed_action="device.uninstall_failed"):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Mật khẩu phụ huynh không đúng")
    revoke_device(db, device)
    cmd_svc.cancel_pending(db, device.id)
    write_audit(db, user_id=parent.id, actor_type="device", action="device.uninstall", ip_address=ip,
                new_value={"device_id": device.id, "child_id": device.child_id})
    db.commit()
    await manager.kick(device.id, reason="uninstalled")
    return {"uninstall_authorized": True}
