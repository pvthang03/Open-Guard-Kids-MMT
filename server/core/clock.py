"""Tiện ích thời gian. Toàn bộ server lưu và so sánh thời gian dạng UTC *naive*
(SQLite không lưu múi giờ) và chỉ gắn hậu tố 'Z' khi trả ra JSON."""
from datetime import datetime, timezone


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def to_naive_utc(dt: datetime) -> datetime:
    """Chuẩn hóa datetime bất kỳ (có/không tz) về UTC naive."""
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def iso_z(dt: datetime) -> str:
    return dt.replace(tzinfo=timezone.utc).isoformat().replace("+00:00", "Z")
