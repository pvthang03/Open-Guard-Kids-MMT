"""Nhận lô sự kiện từ Agent, chống lưu trùng bằng idempotency_key."""
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from core.clock import utcnow
from models import Device, Event, Policy
from schemas import EventBatchResult, EventIn


def ingest_events(db: Session, device: Device, events: list[EventIn]) -> EventBatchResult:
    """Cơ chế idempotent (vì mạng chập chờn nên Agent có thể gửi lại cùng một lô nhiều lần):

    1. Hỏi DB một lần xem khóa nào của thiết bị này đã tồn tại -> bỏ qua.
    2. Loại trùng ngay trong lô.
    3. Insert phần còn lại. Nếu hai request song song cùng chèn một khóa, ràng buộc
       UNIQUE(device_id, idempotency_key) của DB là chốt chặn cuối: lúc đó chuyển sang
       chèn từng dòng với SAVEPOINT và bỏ qua dòng bị trùng.

    device_id và child_id lấy từ TOKEN/DB, không lấy từ body -> agent không ghi hộ thiết bị khác.
    """
    keys = [e.idempotency_key for e in events]
    existing = set(db.scalars(select(Event.idempotency_key)
                              .where(Event.device_id == device.id, Event.idempotency_key.in_(keys))))

    # policy_id chỉ được giữ nếu thực sự thuộc phụ huynh của thiết bị (tránh tham chiếu chéo)
    claimed = {e.policy_id for e in events if e.policy_id is not None}
    parent_id = device.child.parent_id
    valid_policy_ids = set(db.scalars(select(Policy.id).where(Policy.parent_id == parent_id,
                                                              Policy.id.in_(claimed)))) if claimed else set()

    now, seen, rows = utcnow(), set(existing), []
    for e in events:
        if e.idempotency_key in seen:
            continue
        seen.add(e.idempotency_key)
        rows.append(dict(device_id=device.id, child_id=device.child_id,
                         policy_id=e.policy_id if e.policy_id in valid_policy_ids else None,
                         type=e.type, subject=e.subject, duration_sec=e.duration_sec,
                         timestamp=e.timestamp, received_at=now, idempotency_key=e.idempotency_key))

    inserted = _insert_rows(db, rows)
    return EventBatchResult(received=len(events), inserted=inserted, duplicates=len(events) - inserted)


def _insert_rows(db: Session, rows: list[dict]) -> int:
    try:
        db.add_all([Event(**r) for r in rows])
        db.commit()
        return len(rows)
    except IntegrityError:           # hiếm: đụng độ với request song song
        db.rollback()
    inserted = 0
    for r in rows:
        try:
            with db.begin_nested():  # SAVEPOINT: một dòng lỗi không làm hỏng cả lô
                db.add(Event(**r))
            inserted += 1
        except IntegrityError:
            pass
    db.commit()
    return inserted
