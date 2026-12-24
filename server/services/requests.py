"""NT3 — Trẻ có tiếng nói: tạo yêu cầu, phụ huynh duyệt/từ chối, hệ quả tự động khi duyệt.

  more_time + duyệt  -> tạo lệnh ADD_TIME_15M (đi qua WebSocket < 5 s, dự phòng heartbeat).
  unblock   + duyệt  -> (mặc định) tạo phiên bản policy mới cho riêng đứa trẻ: thêm tên miền vào
                        whitelist, bỏ khỏi blacklist. Ghi AuditLog như mọi lần đổi luật (trẻ xem được).
  Từ chối            -> vẫn phải có trạng thái + (khuyến khích) lời giải thích, để trẻ không bị "im lặng".
"""
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from core.clock import utcnow
from core.config import settings
from models import Child, ChildRequest, Command, Device, Policy
from schemas import DOMAIN_RE, ChildRequestCreate, PolicyConfig, RequestDecision
from services import commands as cmd_svc
from services.audit import write_audit
from services.policy import create_policy_version, latest_in_scope, normalize_config


class TooManyPending(Exception):
    pass


class AlreadyDecided(Exception):
    pass


def create_request(db: Session, device: Device, body: ChildRequestCreate) -> ChildRequest:
    pending = db.scalar(select(func.count(ChildRequest.id)).where(
        ChildRequest.device_id == device.id, ChildRequest.status == "pending")) or 0
    if pending >= settings.max_pending_requests:
        raise TooManyPending
    req = ChildRequest(device_id=device.id, child_id=device.child_id, type=body.type,
                       subject=body.subject, message=body.message, status="pending", created_at=utcnow())
    db.add(req)
    db.flush()
    return req


def get_owned_request(db: Session, parent_id: int, request_id: int) -> ChildRequest | None:
    """Chống IDOR: JOIN tới Child để ràng buộc parent_id ngay trong truy vấn."""
    return db.scalar(select(ChildRequest).join(Child, ChildRequest.child_id == Child.id)
                     .where(ChildRequest.id == request_id, Child.parent_id == parent_id))


def list_for_parent(db: Session, parent_id: int, status: str | None, child_id: int | None,
                    limit: int, offset: int) -> list[ChildRequest]:
    q = select(ChildRequest).join(Child, ChildRequest.child_id == Child.id).where(Child.parent_id == parent_id)
    if status:
        q = q.where(ChildRequest.status == status)
    if child_id is not None:
        q = q.where(ChildRequest.child_id == child_id)
    return list(db.scalars(q.order_by(ChildRequest.id.desc()).limit(limit).offset(offset)))


def list_for_child(db: Session, child_id: int, limit: int = 50) -> list[ChildRequest]:
    return list(db.scalars(select(ChildRequest).where(ChildRequest.child_id == child_id)
                           .order_by(ChildRequest.id.desc()).limit(limit)))


def _whitelist_domain(db: Session, parent_id: int, child_id: int, domain: str, ip: str | None) -> Policy:
    """Tạo policy mới cho riêng đứa trẻ, dựa trên policy đang hiệu lực, với `domain` được cho phép."""
    current = latest_in_scope(db, parent_id, child_id) or latest_in_scope(db, parent_id, None)
    cfg = dict(current.config_data) if current else PolicyConfig().model_dump(mode="json")
    domains = dict(cfg.get("domains", {}))
    domains["whitelist"] = sorted(set(domains.get("whitelist", [])) | {domain})
    domains["blacklist"] = [d for d in domains.get("blacklist", []) if d != domain]
    cfg["domains"] = domains
    new_cfg = normalize_config(PolicyConfig.model_validate(cfg))
    policy = create_policy_version(db, parent_id, child_id, new_cfg)
    write_audit(db, user_id=parent_id, action="policy.update", ip_address=ip,
                old_value={"version": current.version, "config": current.config_data} if current else None,
                new_value={"version": policy.version, "child_id": child_id, "config": policy.config_data,
                           "reason": "unblock_request_approved"})
    return policy


def decide(db: Session, parent_id: int, req: ChildRequest, decision: RequestDecision,
           ip: str | None) -> tuple[ChildRequest, Command | None, Policy | None]:
    if req.status != "pending":
        raise AlreadyDecided
    req.status = "approved" if decision.approve else "denied"
    req.parent_reply = (decision.reply or "").strip() or None
    req.decided_at, req.decided_by = utcnow(), parent_id

    cmd = policy = None
    if decision.approve and req.type == "more_time":
        device = db.get(Device, req.device_id)
        if device is not None and device.is_active:
            cmd = cmd_svc.create_command(db, device.id, "ADD_TIME_15M", parent_id)
    elif (decision.approve and req.type == "unblock" and decision.add_to_whitelist
          and req.subject and DOMAIN_RE.match(req.subject)):
        policy = _whitelist_domain(db, parent_id, req.child_id, req.subject, ip)

    write_audit(db, user_id=parent_id, action="request.decide", ip_address=ip,
                new_value={"request_id": req.id, "child_id": req.child_id, "type": req.type,
                           "subject": req.subject, "status": req.status, "reply": req.parent_reply,
                           "command_id": cmd.id if cmd else None,
                           "policy_version": policy.version if policy else None})
    return req, cmd, policy


def decided_message(req: ChildRequest) -> dict:
    """Khung tin WebSocket báo cho Agent/Tray UI biết phụ huynh đã phản hồi."""
    return {"type": "request_decided",
            "request": {"id": req.id, "type": req.type, "subject": req.subject,
                        "status": req.status, "parent_reply": req.parent_reply}}
