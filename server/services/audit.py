"""Ghi nhật ký kiểm toán. Hàm KHÔNG commit: caller commit cùng transaction với thay đổi chính,
nhờ vậy 'đã đổi policy' và 'đã ghi log' luôn xảy ra cùng nhau hoặc cùng không xảy ra."""
from sqlalchemy.orm import Session

from models import AuditLog


def write_audit(db: Session, *, user_id: int | None, action: str,
                old_value: dict | None = None, new_value: dict | None = None,
                ip_address: str | None = None, actor_type: str = "parent") -> AuditLog:
    entry = AuditLog(user_id=user_id, actor_type=actor_type, action=action,
                     old_value=old_value, new_value=new_value, ip_address=ip_address)
    db.add(entry)
    return entry
