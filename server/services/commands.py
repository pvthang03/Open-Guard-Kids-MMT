"""Hàng đợi lệnh khẩn (LOCK_NOW / UNLOCK / ADD_TIME_15M / WIPE_LOCAL_DATA)."""
from datetime import timedelta

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from core.clock import iso_z, utcnow
from core.config import settings
from models import Command


def create_command(db: Session, device_id: int, cmd_type: str, parent_id: int | None) -> Command:
    now = utcnow()
    cmd = Command(device_id=device_id, type=cmd_type, status="pending", created_by=parent_id,
                  created_at=now, expires_at=now + timedelta(seconds=settings.command_ttl_sec))
    db.add(cmd)
    db.flush()
    return cmd


def pending_commands(db: Session, device_id: int) -> list[Command]:
    """Lệnh chưa ACK và chưa hết hạn. Lệnh hết hạn (mặc định 10 phút) bị bỏ qua để một
    LOCK_NOW 'cũ' không khóa máy trẻ bất ngờ sau khi máy bật lại."""
    return list(db.scalars(select(Command).where(
        Command.device_id == device_id, Command.status == "pending",
        Command.expires_at > utcnow()).order_by(Command.id)))


def ack_commands(db: Session, device_id: int, ids: list[int]) -> int:
    """Điều kiện device_id == ... đảm bảo agent chỉ ACK được lệnh của chính nó."""
    res = db.execute(update(Command)
                     .where(Command.device_id == device_id, Command.id.in_(ids), Command.status == "pending")
                     .values(status="acked", acked_at=utcnow())
                     .execution_options(synchronize_session=False))
    return res.rowcount


def cancel_pending(db: Session, device_id: int) -> None:
    db.execute(update(Command).where(Command.device_id == device_id, Command.status == "pending")
               .values(status="cancelled").execution_options(synchronize_session=False))


def command_message(cmd: Command) -> dict:
    """Khung tin gửi qua WebSocket."""
    return {"type": "command",
            "command": {"id": cmd.id, "type": cmd.type,
                        "created_at": iso_z(cmd.created_at), "expires_at": iso_z(cmd.expires_at)}}
