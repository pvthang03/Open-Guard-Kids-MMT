"""API dành cho phụ huynh (Dashboard gọi): quản lý con, thiết bị, policy, lệnh khẩn, báo cáo, nhật ký.

Quy tắc phân quyền: MỌI truy vấn đều ràng buộc parent_id == phụ huynh trong token (xem services/devices.py)."""
from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from core.clock import to_naive_utc, utcnow
from core.config import settings
from core.deps import get_current_parent
from core.ratelimit import client_ip
from core.security import generate_enrollment_code
from database import get_db
from models import AuditLog, Child, ChildRequest, Device, Event, Parent
from schemas import (AuditOut, ChildCreate, ChildOut, CommandCreate, CommandCreated, DeletedCount,
                     DeviceOut, EnrollmentCodeOut, EnrollmentCodeRequest, EventOut, PolicyAdminOut,
                     PolicyUpdate)
from services import commands as cmd_svc
from services.audit import write_audit
from services.devices import get_owned_child, get_owned_device, list_owned_devices, revoke_device
from services.policy import (create_policy_version, devices_affected, ensure_default_policy,
                             latest_in_scope, normalize_config)
from services.ws_manager import manager

router = APIRouter(tags=["parent"])


# ───────────── Con ─────────────
@router.post("/children", response_model=ChildOut, status_code=status.HTTP_201_CREATED)
def create_child(body: ChildCreate, parent: Parent = Depends(get_current_parent), db: Session = Depends(get_db)):
    child = Child(parent_id=parent.id, name=body.name)
    db.add(child)
    ensure_default_policy(db, parent.id)
    db.commit()
    return child


@router.get("/children", response_model=list[ChildOut])
def list_children(parent: Parent = Depends(get_current_parent), db: Session = Depends(get_db)):
    return db.scalars(select(Child).where(Child.parent_id == parent.id).order_by(Child.id)).all()


@router.delete("/children/{child_id}/events", response_model=DeletedCount)
async def delete_child_data(child_id: int, request: Request, parent: Parent = Depends(get_current_parent),
                            db: Session = Depends(get_db)):
    """Nút 'Xóa toàn bộ dữ liệu của con tôi' (F3): xóa sự kiện trên server, đồng thời ra lệnh
    WIPE_LOCAL_DATA để agent xóa bộ đệm cục bộ."""
    child = get_owned_child(db, parent.id, child_id)
    if child is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không tìm thấy hồ sơ trẻ")
    deleted = db.execute(delete(Event).where(Event.child_id == child.id)).rowcount
    # Yêu cầu của trẻ chứa lời nhắn của chính trẻ -> cũng là dữ liệu cá nhân, xóa cùng lúc
    requests_deleted = db.execute(delete(ChildRequest).where(ChildRequest.child_id == child.id)).rowcount
    created = [cmd_svc.create_command(db, d.id, "WIPE_LOCAL_DATA", parent.id)
               for d in child.devices if d.is_active]
    write_audit(db, user_id=parent.id, action="child.data_delete", ip_address=client_ip(request),
                new_value={"child_id": child.id, "events_deleted": deleted, "requests_deleted": requests_deleted})
    db.commit()
    for cmd in created:
        await manager.send(cmd.device_id, cmd_svc.command_message(cmd))
    return DeletedCount(deleted=deleted)


# ───────────── Thiết bị & ghép đôi ─────────────
@router.post("/devices/enrollment-codes", response_model=EnrollmentCodeOut, status_code=status.HTTP_201_CREATED)
def create_enrollment_code(body: EnrollmentCodeRequest, request: Request,
                           parent: Parent = Depends(get_current_parent), db: Session = Depends(get_db)):
    """Tạo bản ghi thiết bị 'chờ ghép' + mã 8 ký tự, hạn 10 phút, dùng một lần."""
    child = get_owned_child(db, parent.id, body.child_id)       # IDOR: con phải thuộc phụ huynh này
    if child is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không tìm thấy hồ sơ trẻ")
    expires = utcnow() + timedelta(minutes=settings.enrollment_ttl_min)
    for _ in range(5):                  # mã trùng (cực hiếm) -> thử mã khác
        device = Device(child_id=child.id, name=body.device_name, is_active=False,
                        enrollment_code=generate_enrollment_code(), enrollment_expires_at=expires)
        db.add(device)
        try:
            db.flush()
            break
        except IntegrityError:
            db.rollback()
    else:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Không tạo được mã, thử lại")
    # Không ghi chính mã vào nhật ký (mã là bí mật tạm thời)
    write_audit(db, user_id=parent.id, action="enrollment_code.create", ip_address=client_ip(request),
                new_value={"device_id": device.id, "child_id": child.id, "expires_at": expires.isoformat() + "Z"})
    db.commit()
    return EnrollmentCodeOut(device_id=device.id, enrollment_code=device.enrollment_code, expires_at=expires)


@router.get("/devices", response_model=list[DeviceOut])
def list_devices(parent: Parent = Depends(get_current_parent), db: Session = Depends(get_db)):
    return [DeviceOut(id=d.id, child_id=d.child_id, name=d.name, is_active=d.is_active,
                      online=manager.is_online(d.id), last_seen_at=d.last_seen_at,
                      quota_used_sec=d.quota_used_sec, applied_policy_version=d.applied_policy_version)
            for d in list_owned_devices(db, parent.id)]


@router.delete("/devices/{device_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_device(device_id: int, request: Request, parent: Parent = Depends(get_current_parent),
                        db: Session = Depends(get_db)):
    """Gỡ/thu hồi thiết bị: vô hiệu token, hủy lệnh chờ, ngắt WebSocket."""
    device = get_owned_device(db, parent.id, device_id)
    if device is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không tìm thấy thiết bị")
    was_active = device.is_active
    revoke_device(db, device)
    cmd_svc.cancel_pending(db, device.id)
    write_audit(db, user_id=parent.id, action="device.revoke", ip_address=client_ip(request),
                old_value={"device_id": device.id, "was_active": was_active})
    db.commit()
    await manager.kick(device_id)


# ───────────── Policy ─────────────
@router.get("/policies/current", response_model=PolicyAdminOut)
def get_current_policy(child_id: int | None = Query(None), parent: Parent = Depends(get_current_parent),
                       db: Session = Depends(get_db)):
    if child_id is not None and get_owned_child(db, parent.id, child_id) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không tìm thấy hồ sơ trẻ")
    policy = latest_in_scope(db, parent.id, child_id)
    if policy is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Chưa có policy")
    return policy


@router.put("/policies", response_model=PolicyAdminOut)
async def update_policy(body: PolicyUpdate, request: Request, parent: Parent = Depends(get_current_parent),
                        db: Session = Depends(get_db)):
    """Tạo phiên bản policy mới (giữ nguyên lịch sử) + GHI AUDITLOG với giá trị cũ/mới trong CÙNG transaction.
    Sau commit, đẩy gợi ý 'policy_updated' tới các agent đang online; agent offline/hụt tin vẫn nhận
    được qua heartbeat (<= 60s)."""
    if body.child_id is not None and get_owned_child(db, parent.id, body.child_id) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không tìm thấy hồ sơ trẻ")
    try:
        config_data = normalize_config(body.config)
    except ValueError as e:
        raise HTTPException(422, str(e))

    # Giá trị "cũ" = policy đang CÓ HIỆU LỰC trước thay đổi (policy riêng của con, nếu chưa có thì policy mặc định)
    old = latest_in_scope(db, parent.id, body.child_id) or latest_in_scope(db, parent.id, None)
    try:
        policy = create_policy_version(db, parent.id, body.child_id, config_data)
        write_audit(db, user_id=parent.id, action="policy.update", ip_address=client_ip(request),
                    old_value={"version": old.version, "config": old.config_data} if old else None,
                    new_value={"version": policy.version, "child_id": body.child_id, "config": policy.config_data})
        db.commit()
    except IntegrityError:        # hai lần lưu đồng thời cùng số phiên bản
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "Policy vừa bị thay đổi, vui lòng thử lại")

    for device_id in devices_affected(db, policy):
        await manager.send(device_id, {"type": "policy_updated", "version": policy.version})
    return policy


# ───────────── Lệnh khẩn ─────────────
@router.post("/devices/{device_id}/commands", response_model=CommandCreated, status_code=status.HTTP_201_CREATED)
async def send_command(device_id: int, body: CommandCreate, request: Request,
                       parent: Parent = Depends(get_current_parent), db: Session = Depends(get_db)):
    """Gửi lệnh khẩn. Luôn lưu vào hàng đợi DB (độ bền) rồi cố đẩy ngay qua WebSocket (độ trễ thấp).
    Ghi chú: các lệnh DB ở đây là đồng bộ nhưng rất ngắn trên SQLite, chấp nhận được cho quy mô đồ án."""
    device = get_owned_device(db, parent.id, device_id)
    if device is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không tìm thấy thiết bị")
    if not device.is_active:
        raise HTTPException(status.HTTP_409_CONFLICT, "Thiết bị chưa ghép đôi hoặc đã bị gỡ")
    cmd = cmd_svc.create_command(db, device.id, body.type, parent.id)
    write_audit(db, user_id=parent.id, action="command.send", ip_address=client_ip(request),
                new_value={"device_id": device.id, "command_id": cmd.id, "type": body.type})
    db.commit()
    delivered = await manager.send(device.id, cmd_svc.command_message(cmd))
    return CommandCreated(id=cmd.id, type=cmd.type, created_at=cmd.created_at, expires_at=cmd.expires_at,
                          delivered_realtime=delivered)


# ───────────── Báo cáo & nhật ký ─────────────
@router.get("/devices/{device_id}/events", response_model=list[EventOut])
def list_device_events(device_id: int, parent: Parent = Depends(get_current_parent), db: Session = Depends(get_db),
                       since: datetime | None = Query(None), limit: int = Query(100, ge=1, le=500),
                       offset: int = Query(0, ge=0)):
    if get_owned_device(db, parent.id, device_id) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không tìm thấy thiết bị")
    q = select(Event).where(Event.device_id == device_id)
    if since is not None:
        q = q.where(Event.timestamp >= to_naive_utc(since))
    return db.scalars(q.order_by(Event.timestamp.desc()).limit(limit).offset(offset)).all()


@router.get("/audit", response_model=list[AuditOut])
def list_audit(parent: Parent = Depends(get_current_parent), db: Session = Depends(get_db),
               limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)):
    rows = db.scalars(select(AuditLog).where(AuditLog.user_id == parent.id)
                      .order_by(AuditLog.id.desc()).limit(limit).offset(offset)).all()
    return rows
