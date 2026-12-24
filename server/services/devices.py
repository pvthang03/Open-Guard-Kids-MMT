"""Truy vấn thiết bị có kiểm tra QUYỀN SỞ HỮU NGAY TẦNG TRUY VẤN (chống IDOR).

Mọi hàm `get_owned_*` đều đưa parent_id vào mệnh đề WHERE/JOIN: nếu id thuộc người khác,
kết quả là None giống hệt id không tồn tại -> router trả 404, không để lộ sự tồn tại."""
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from core.clock import utcnow
from core.security import (create_device_refresh_token, encrypt_field, generate_device_secret,
                           hash_token)
from models import Child, Device


def secret_aad(device_id: int) -> str:
    return f"device:{device_id}:secret"


def get_owned_child(db: Session, parent_id: int, child_id: int) -> Child | None:
    return db.scalar(select(Child).where(Child.id == child_id, Child.parent_id == parent_id))


def get_owned_device(db: Session, parent_id: int, device_id: int) -> Device | None:
    return db.scalar(select(Device).join(Child, Device.child_id == Child.id)
                     .where(Device.id == device_id, Child.parent_id == parent_id))


def list_owned_devices(db: Session, parent_id: int) -> list[Device]:
    return list(db.scalars(select(Device).join(Child, Device.child_id == Child.id)
                           .where(Child.parent_id == parent_id).order_by(Device.id)))


def enroll_device(db: Session, code: str, fingerprint: str) -> tuple[Device, str, str] | None:
    """Tiêu thụ mã ghép đôi. Trả (device, device_secret, refresh_token) hoặc None nếu mã
    sai / hết hạn / đã dùng — TẤT CẢ các trường hợp lỗi trả cùng kết quả (không có 'oracle').

    Kiểm tra hạn 10 phút nằm ngay trong câu SELECT (enrollment_expires_at > now) VÀ trong câu
    UPDATE. UPDATE có điều kiện `enrollment_code == code AND is_active = 0` là thao tác nguyên tử:
    nếu hai agent cùng gửi một mã đúng lúc, chỉ MỘT UPDATE khớp 1 dòng -> mã dùng đúng một lần.
    """
    now = utcnow()
    device = db.scalar(select(Device).where(
        Device.enrollment_code == code,
        Device.enrollment_expires_at > now,          # ← kiểm tra mã còn hạn 10 phút
        Device.is_active.is_(False),
    ))
    if device is None:
        return None

    secret = generate_device_secret()
    refresh = create_device_refresh_token(device.id)
    result = db.execute(
        update(Device)
        .where(Device.id == device.id, Device.enrollment_code == code, Device.is_active.is_(False))
        .values(device_fingerprint=fingerprint, enrollment_code=None, enrollment_expires_at=None,
                is_active=True, enrolled_at=now, last_seen_at=now,
                device_secret_enc=encrypt_field(secret, secret_aad(device.id)),
                refresh_token_hash=hash_token(refresh))
        .execution_options(synchronize_session=False)
    )
    if result.rowcount != 1:      # thua cuộc đua với request khác
        db.rollback()
        return None

    # Cài lại trên cùng một máy: vô hiệu bản ghi cũ (CHỈ trong phạm vi cùng phụ huynh)
    same_parent = select(Child.id).where(Child.parent_id == device.child.parent_id)
    db.execute(update(Device)
               .where(Device.device_fingerprint == fingerprint, Device.id != device.id,
                      Device.child_id.in_(same_parent))
               .values(is_active=False, refresh_token_hash=None, device_secret_enc=None)
               .execution_options(synchronize_session=False))
    db.refresh(device)
    return device, secret, refresh


def revoke_device(db: Session, device: Device) -> None:
    """Thu hồi: get_current_device kiểm tra is_active ở MỖI request nên mọi access token
    còn hạn của thiết bị này mất hiệu lực ngay lập tức, không phải chờ 15 phút."""
    device.is_active = False
    device.refresh_token_hash = None
    device.device_secret_enc = None
    device.enrollment_code = None
    device.enrollment_expires_at = None
