"""Logic chính sách: đánh phiên bản, ký toàn vẹn (HMAC), chọn policy hiệu lực cho thiết bị.

HAI lớp chữ ký:
  (1) `Policy.hmac_signature` — HMAC bằng khóa máy chủ (OGK_POLICY_HMAC_KEY), lưu trong DB.
      Mục đích: phát hiện ai đó sửa thẳng file SQLite. Server kiểm tra trước khi phát policy.
  (2) Chữ ký gửi cho Agent — HMAC bằng `device_secret` riêng từng thiết bị (cấp lúc ghép đôi).
      Lý do: Agent không thể (và không nên) giữ khóa chung của máy chủ; nếu mọi agent dùng
      chung một khóa thì trẻ trích khóa từ máy mình là giả mạo được policy cho cả hệ thống.
"""
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from core.clock import utcnow
from core.config import settings
from core.constants import ALWAYS_ALLOW_DOMAINS
from core.security import canonical_json, hmac_sha256_hex
from models import Child, Device, Policy
from schemas import PolicyConfig


# ───────────── Chữ ký ─────────────
def sign_at_rest(policy: Policy) -> str:
    msg = canonical_json({
        "id": policy.id, "parent_id": policy.parent_id, "child_id": policy.child_id,
        "version": policy.version, "config": policy.config_data,
    })
    return hmac_sha256_hex(settings.policy_hmac_key, msg)


def verify_at_rest(policy: Policy) -> bool:
    import hmac
    return hmac.compare_digest(policy.hmac_signature, sign_at_rest(policy))


def sign_for_device(device_secret: str, device_id: int, version: int, config: dict) -> str:
    """Chuỗi được ký = canonical_json({"config":..., "device_id":..., "version":...})."""
    msg = canonical_json({"config": config, "device_id": device_id, "version": version})
    return hmac_sha256_hex(device_secret.encode(), msg)


# ───────────── Kiểm tra & chuẩn hóa nội dung ─────────────
def _overlaps(domain: str, safe: str) -> bool:
    return domain == safe or domain.endswith("." + safe) or safe.endswith("." + domain)


def normalize_config(config: PolicyConfig) -> dict:
    """Trả về dict JSON đã chuẩn hóa. Ném ValueError nếu vi phạm NT6 (chặn miền miễn chặn vĩnh viễn)."""
    data = config.model_dump(mode="json")
    for d in data["domains"]["blacklist"]:
        for safe in ALWAYS_ALLOW_DOMAINS:
            if _overlaps(d, safe):
                raise ValueError(f"Không thể chặn {d!r}: thuộc danh sách miễn chặn vĩnh viễn (an toàn trẻ em)")
    data["domains"]["whitelist"] = sorted(set(data["domains"]["whitelist"]) | set(ALWAYS_ALLOW_DOMAINS))
    return data


# ───────────── Truy vấn ─────────────
def latest_in_scope(db: Session, parent_id: int, child_id: int | None) -> Policy | None:
    scope = Policy.child_id.is_(None) if child_id is None else Policy.child_id == child_id
    return db.scalar(select(Policy).where(Policy.parent_id == parent_id, scope)
                     .order_by(Policy.version.desc()).limit(1))


def effective_policy(db: Session, device: Device) -> Policy | None:
    """Policy riêng của đứa trẻ (nếu có) được ưu tiên hơn policy mặc định của phụ huynh."""
    child = device.child
    return latest_in_scope(db, child.parent_id, child.id) or latest_in_scope(db, child.parent_id, None)


def create_policy_version(db: Session, parent_id: int, child_id: int | None, config_data: dict) -> Policy:
    """Tạo bản mới. version = max(version của phụ huynh) + 1 (đơn điệu tăng).
    Ràng buộc UNIQUE(parent_id, version) chặn hai request đồng thời cùng cấp một số phiên bản."""
    next_version = (db.scalar(select(func.max(Policy.version)).where(Policy.parent_id == parent_id)) or 0) + 1
    policy = Policy(parent_id=parent_id, child_id=child_id, version=next_version,
                    config_data=config_data, hmac_signature="", created_at=utcnow())
    db.add(policy)
    db.flush()                       # cần policy.id để ký
    policy.hmac_signature = sign_at_rest(policy)
    return policy


def ensure_default_policy(db: Session, parent_id: int) -> Policy:
    existing = latest_in_scope(db, parent_id, None)
    if existing:
        return existing
    return create_policy_version(db, parent_id, None, normalize_config(PolicyConfig()))


def devices_affected(db: Session, policy: Policy) -> list[int]:
    """Các thiết bị đang active mà policy này là policy hiệu lực (để đẩy gợi ý cập nhật qua WebSocket)."""
    rows = db.scalars(select(Device).join(Child, Device.child_id == Child.id)
                      .where(Child.parent_id == policy.parent_id, Device.is_active.is_(True))).all()
    return [d.id for d in rows if (ep := effective_policy(db, d)) and ep.id == policy.id]
