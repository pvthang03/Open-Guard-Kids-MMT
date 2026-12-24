"""SQLAlchemy models.

Quan hệ:  Parent 1──n Child 1──n Device 1──n Event
          Parent 1──n Policy (child_id = NULL nghĩa là policy mặc định cho mọi con)
          Device 1──n Command (hàng đợi lệnh khẩn)
          Device 1──n ChildRequest (yêu cầu của trẻ: xin thêm giờ / báo chặn nhầm — NT3)
AuditLog không dùng khóa ngoại để nhật ký còn nguyên cả khi xóa tài khoản/thiết bị.
"""
from datetime import datetime

from sqlalchemy import (JSON, Boolean, DateTime, ForeignKey, Index, Integer, String,
                        Text, UniqueConstraint)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from core.clock import utcnow
from database import Base


class Parent(Base):
    __tablename__ = "parents"

    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(String(254), unique=True, index=True)
    hashed_password: Mapped[str] = mapped_column(String(255))          # Argon2id
    # Vai trò (F5): "parent" (mặc định) | "admin" (vận hành hệ thống, KHÔNG xem dữ liệu nhà khác)
    role: Mapped[str] = mapped_column(String(10), default="parent")
    # Khóa tạm tài khoản (F5): 5 lần sai liên tiếp -> khóa 15 phút
    failed_login_count: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    # "Phiên bản phiên": nhúng vào JWT (claim `sv`). Đăng xuất = tăng số này -> mọi JWT cũ
    # của phụ huynh mất hiệu lực NGAY phía máy chủ (F5: đăng xuất hủy phiên phía server).
    session_version: Mapped[int] = mapped_column(Integer, default=0)
    # TOTP hai yếu tố (F5 — điểm cộng). Bí mật lưu đã mã hóa AES-GCM; totp_last_step chống phát lại mã cũ.
    totp_secret_enc: Mapped[str | None] = mapped_column(String(255), nullable=True)
    totp_enabled: Mapped[bool] = mapped_column(Boolean, default=False, server_default="0")
    totp_last_step: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    children: Mapped[list["Child"]] = relationship(back_populates="parent", cascade="all, delete-orphan")
    policies: Mapped[list["Policy"]] = relationship(back_populates="parent", cascade="all, delete-orphan")


class Child(Base):
    __tablename__ = "children"

    id: Mapped[int] = mapped_column(primary_key=True)
    parent_id: Mapped[int] = mapped_column(ForeignKey("parents.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(100))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    parent: Mapped[Parent] = relationship(back_populates="children")
    devices: Mapped[list["Device"]] = relationship(back_populates="child", cascade="all, delete-orphan")


class Device(Base):
    """Một máy của trẻ. Vòng đời:
    (1) phụ huynh tạo bản ghi 'chờ ghép' kèm enrollment_code, is_active=False
    (2) agent gửi mã -> server điền fingerprint, xóa mã (dùng 1 lần), is_active=True
    (3) phụ huynh gỡ thiết bị -> is_active=False (thu hồi mọi token ngay lập tức)
    """
    __tablename__ = "devices"

    id: Mapped[int] = mapped_column(primary_key=True)
    child_id: Mapped[int] = mapped_column(ForeignKey("children.id", ondelete="CASCADE"), index=True)
    name: Mapped[str | None] = mapped_column(String(100), nullable=True)
    device_fingerprint: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    enrollment_code: Mapped[str | None] = mapped_column(String(8), unique=True, nullable=True)
    enrollment_expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=False)

    # Bí mật riêng của thiết bị, dùng làm khóa HMAC ký policy. Lưu dạng AES-GCM.
    device_secret_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    # SHA-256 của refresh token đang hợp lệ (không lưu token gốc)
    refresh_token_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)

    enrolled_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    quota_used_sec: Mapped[int] = mapped_column(Integer, default=0)          # từ heartbeat
    applied_policy_version: Mapped[int] = mapped_column(Integer, default=0)  # từ heartbeat
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    child: Mapped[Child] = relationship(back_populates="devices")


class Policy(Base):
    """Mỗi lần sửa luật tạo MỘT dòng mới (giữ lịch sử). `version` tăng đơn điệu theo từng phụ huynh."""
    __tablename__ = "policies"
    __table_args__ = (UniqueConstraint("parent_id", "version", name="uq_policy_parent_version"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    parent_id: Mapped[int] = mapped_column(ForeignKey("parents.id", ondelete="CASCADE"), index=True)
    child_id: Mapped[int | None] = mapped_column(ForeignKey("children.id", ondelete="CASCADE"), nullable=True, index=True)
    version: Mapped[int] = mapped_column(Integer)
    config_data: Mapped[dict] = mapped_column(JSON)       # hạn mức giờ, lịch tuần, whitelist/blacklist...
    hmac_signature: Mapped[str] = mapped_column(String(64))   # HMAC-SHA256 hex, bảo vệ toàn vẹn khi lưu trữ
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    parent: Mapped[Parent] = relationship(back_populates="policies")


class Event(Base):
    """Chỉ lưu siêu dữ liệu (NT2 - tối thiểu dữ liệu): KHÔNG URL đầy đủ, tiêu đề cửa sổ, phím gõ, ảnh chụp."""
    __tablename__ = "events"
    __table_args__ = (
        # Khóa chống trùng được gắn với từng thiết bị: thiết bị A không thể "chiếm" khóa của thiết bị B
        UniqueConstraint("device_id", "idempotency_key", name="uq_event_device_idem"),
        Index("ix_event_child_ts", "child_id", "timestamp"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), index=True)
    child_id: Mapped[int] = mapped_column(ForeignKey("children.id", ondelete="CASCADE"))
    policy_id: Mapped[int | None] = mapped_column(ForeignKey("policies.id", ondelete="SET NULL"), nullable=True)
    type: Mapped[str] = mapped_column(String(32))
    subject: Mapped[str] = mapped_column(String(253))      # tên app hoặc tên miền
    duration_sec: Mapped[int] = mapped_column(Integer, default=0)
    timestamp: Mapped[datetime] = mapped_column(DateTime)  # giờ do agent ghi nhận (UTC)
    received_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    idempotency_key: Mapped[str] = mapped_column(String(100))


class Command(Base):
    """Hàng đợi lệnh khẩn. Lệnh nằm ở trạng thái 'pending' cho tới khi agent ACK hoặc hết hạn,
    nên dù WebSocket đứt thì lệnh vẫn đến được qua heartbeat kế tiếp (<= 60s)."""
    __tablename__ = "commands"

    id: Mapped[int] = mapped_column(primary_key=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), index=True)
    type: Mapped[str] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(10), default="pending")   # pending | acked | cancelled
    created_by: Mapped[int | None] = mapped_column(Integer, nullable=True)   # parent_id
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    acked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class Task(Base):
    """F1 CÓ THÌ TỐT — "thưởng giờ khi hoàn thành nhiệm vụ". Phụ huynh giao việc (vd 'Làm xong bài tập toán')
    kèm số phút thưởng; trẻ bấm 'Em đã làm xong' trên Tray; phụ huynh xác nhận -> cộng giờ qua lệnh ADD_TIME_15M.

    open -> claimed (trẻ báo xong) -> rewarded (đã cộng giờ)  ·  open/claimed -> cancelled (phụ huynh hủy)"""
    __tablename__ = "tasks"

    id: Mapped[int] = mapped_column(primary_key=True)
    child_id: Mapped[int] = mapped_column(ForeignKey("children.id", ondelete="CASCADE"), index=True)
    title: Mapped[str] = mapped_column(String(120))
    reward_minutes: Mapped[int] = mapped_column(Integer)            # bội số 15 (15..60)
    status: Mapped[str] = mapped_column(String(10), default="open")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    claimed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    rewarded_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class ChildRequest(Base):
    """NT3 — Trẻ có tiếng nói: 'Xin thêm giờ' (more_time) và 'Em nghĩ trang này bị chặn nhầm' (unblock).
    Mọi yêu cầu được lưu lại và PHẢI có phản hồi (approved/denied + lời nhắn của phụ huynh)."""
    __tablename__ = "child_requests"
    __table_args__ = (Index("ix_request_child_status", "child_id", "status"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), index=True)
    child_id: Mapped[int] = mapped_column(ForeignKey("children.id", ondelete="CASCADE"))
    type: Mapped[str] = mapped_column(String(16))                       # more_time | unblock
    subject: Mapped[str | None] = mapped_column(String(253), nullable=True)   # tên app / tên miền (unblock)
    message: Mapped[str | None] = mapped_column(String(200), nullable=True)   # lời nhắn ngắn của trẻ
    status: Mapped[str] = mapped_column(String(10), default="pending")  # pending | approved | denied
    parent_reply: Mapped[str | None] = mapped_column(String(200), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    decided_by: Mapped[int | None] = mapped_column(Integer, nullable=True)   # parent_id


class AuditLog(Base):
    """Nhật ký kiểm toán: ai - lúc nào - từ IP nào - giá trị cũ/mới. Trẻ được quyền xem (NT5)."""
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int | None] = mapped_column(Integer, index=True, nullable=True)  # id phụ huynh liên quan
    actor_type: Mapped[str] = mapped_column(String(10), default="parent")           # parent | device | system
    action: Mapped[str] = mapped_column(String(50), index=True)
    old_value: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    new_value: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(45), nullable=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
