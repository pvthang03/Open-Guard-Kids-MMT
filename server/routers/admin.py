"""Vai trò `admin` (F5): vận hành hệ thống.

Nguyên tắc tối thiểu dữ liệu: admin chỉ thấy SỐ LIỆU TỔNG HỢP và tình trạng toàn vẹn, KHÔNG có API nào
đọc sự kiện/báo cáo/nhật ký của gia đình khác. Dữ liệu của trẻ chỉ phụ huynh sở hữu và chính trẻ xem được.
"""
from datetime import timedelta

from fastapi import APIRouter, Depends, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from core.clock import utcnow
from core.config import settings
from core.deps import get_current_admin
from core.ratelimit import client_ip
from database import get_db
from models import Child, ChildRequest, Command, Device, Event, Parent, Policy
from schemas import AdminOverview
from services.audit import write_audit
from services.policy import verify_at_rest
from services.retention import purge_expired
from services.ws_manager import manager

router = APIRouter(prefix="/admin", tags=["admin"])


def _count(db: Session, stmt) -> int:
    return db.scalar(stmt) or 0


@router.get("/overview", response_model=AdminOverview)
def overview(_admin: Parent = Depends(get_current_admin), db: Session = Depends(get_db)):
    now = utcnow()
    active_ids = list(db.scalars(select(Device.id).where(Device.is_active.is_(True))))
    tampered = [p.id for p in db.scalars(select(Policy)) if not verify_at_rest(p)]
    return AdminOverview(
        parents=_count(db, select(func.count(Parent.id))),
        children=_count(db, select(func.count(Child.id))),
        devices_active=len(active_ids),
        devices_online=sum(1 for i in active_ids if manager.is_online(i)),
        events_last_24h=_count(db, select(func.count(Event.id)).where(Event.received_at >= now - timedelta(days=1))),
        pending_commands=_count(db, select(func.count(Command.id)).where(Command.status == "pending",
                                                                          Command.expires_at > now)),
        pending_requests=_count(db, select(func.count(ChildRequest.id)).where(ChildRequest.status == "pending")),
        policies_total=_count(db, select(func.count(Policy.id))),
        policies_integrity_failed=tampered,
        retention_days=settings.retention_days,
    )


@router.post("/retention/run")
def run_retention(request: Request, admin: Parent = Depends(get_current_admin), db: Session = Depends(get_db)):
    """Chạy ngay tác vụ xóa dữ liệu quá hạn (bình thường chạy nền mỗi 6 giờ)."""
    stats = purge_expired(db, settings.retention_days)
    write_audit(db, user_id=admin.id, actor_type="admin", action="admin.retention_run",
                ip_address=client_ip(request), new_value=stats)
    db.commit()
    return stats
