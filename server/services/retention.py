"""Tự động xóa dữ liệu quá hạn lưu trữ (F3: 90 ngày), lệnh cũ, yêu cầu / nhiệm vụ cũ của trẻ và AuditLog > 12 tháng."""
from datetime import timedelta

from sqlalchemy import delete
from sqlalchemy.orm import Session

from core.clock import utcnow
from core.config import settings
from models import AuditLog, ChildRequest, Command, Event, Task


def purge_expired(db: Session, retention_days: int) -> dict[str, int]:
    """Dùng `received_at` (giờ máy chủ) thay vì `timestamp` (do agent khai) để một agent
    khai giờ giả cũng không né được/hoặc gây xóa sớm. Hàm gọi định kỳ từ main.py."""
    now = utcnow()
    cutoff = now - timedelta(days=retention_days)
    ev = db.execute(delete(Event).where(Event.received_at < cutoff))
    cm = db.execute(delete(Command).where(Command.expires_at < now - timedelta(days=1)))
    # Yêu cầu của trẻ (có lời nhắn) cũng là dữ liệu cá nhân -> cùng thời hạn 90 ngày
    rq = db.execute(delete(ChildRequest).where(ChildRequest.created_at < cutoff))
    # Nhiệm vụ đã thưởng / đã hủy: cùng thời hạn 90 ngày (nhiệm vụ đang mở thì giữ)
    tk = db.execute(delete(Task).where(Task.status.in_(("rewarded", "cancelled")), Task.created_at < cutoff))
    # AuditLog là bằng chứng minh bạch (NT5) nên giữ lâu hơn, nhưng không vô thời hạn: 12 tháng (đã chốt trong WORKLOAD)
    au = db.execute(delete(AuditLog).where(AuditLog.timestamp < now - timedelta(days=settings.audit_retention_days)))
    db.commit()
    return {"events": ev.rowcount, "commands": cm.rowcount, "requests": rq.rowcount, "tasks": tk.rowcount,
            "audit": au.rowcount}
