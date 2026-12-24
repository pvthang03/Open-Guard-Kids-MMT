"""Kiểm tra mật khẩu phụ huynh có khóa tạm (F5) — dùng chung cho đăng nhập dashboard và
gỡ cài đặt trên máy trẻ (F4). Hai luồng chung MỘT bộ đếm: trẻ không thể đoán mật khẩu bằng
màn hình gỡ cài đặt nhiều hơn số lần cho phép ở màn hình đăng nhập."""
from datetime import timedelta

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from core.clock import utcnow
from core.config import settings
from core.security import hash_password, needs_rehash, verify_password
from models import Parent
from services.audit import write_audit


def ensure_not_locked(parent: Parent) -> None:
    now = utcnow()
    if parent.locked_until and parent.locked_until > now:
        wait = int((parent.locked_until - now).total_seconds()) + 1
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS,
                            "Tài khoản tạm khóa do nhập sai nhiều lần, vui lòng thử lại sau",
                            headers={"Retry-After": str(wait)})


def check_parent_password(db: Session, parent: Parent, password: str, *, ip: str | None,
                          actor_type: str = "parent", failed_action: str = "auth.login_failed",
                          reset_on_success: bool = True) -> bool:
    """True nếu đúng mật khẩu (reset bộ đếm). Sai -> tăng bộ đếm, đủ ngưỡng thì khóa 15 phút,
    ghi AuditLog và COMMIT ngay (nếu không, raise phía sau sẽ làm bộ đếm bị rollback).

    reset_on_success=False dùng cho tài khoản bật TOTP: chỉ reset bộ đếm khi CẢ mã TOTP cũng đúng, nếu không
    kẻ biết mật khẩu có thể dò mã 6 số mãi mà không bao giờ bị khóa."""
    ensure_not_locked(parent)
    if verify_password(password, parent.hashed_password):
        if reset_on_success:
            parent.failed_login_count, parent.locked_until = 0, None
        if needs_rehash(parent.hashed_password):     # nâng cấp tham số Argon2 một cách trong suốt
            parent.hashed_password = hash_password(password)
        return True
    record_login_failure(db, parent, ip=ip, actor_type=actor_type, failed_action=failed_action)
    return False


def record_login_failure(db: Session, parent: Parent, *, ip: str | None, actor_type: str = "parent",
                         failed_action: str = "auth.login_failed") -> None:
    """Tăng bộ đếm sai (mật khẩu HOẶC mã TOTP), đủ ngưỡng thì khóa 15 phút; commit ngay."""
    parent.failed_login_count += 1
    if parent.failed_login_count >= settings.login_max_failures:
        parent.locked_until = utcnow() + timedelta(minutes=settings.login_lock_min)
        parent.failed_login_count = 0
        write_audit(db, user_id=parent.id, actor_type=actor_type, action="auth.lockout", ip_address=ip,
                    new_value={"locked_until_minutes": settings.login_lock_min})
    else:
        write_audit(db, user_id=parent.id, actor_type=actor_type, action=failed_action, ip_address=ip)
    db.commit()
