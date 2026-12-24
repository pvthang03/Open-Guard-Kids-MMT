"""Tạo dữ liệu giả lập để kiểm thử/demo (nhiệm vụ 'seed data').

    python seed.py            # thêm dữ liệu demo (bỏ qua nếu đã có)
    python seed.py --reset    # XÓA SẠCH DB rồi tạo lại

Chỉ dùng tên miền/ứng dụng công khai, an toàn (đúng quy định dữ liệu kiểm thử của đề bài).
Tài khoản demo:   demo@example.com  / DemoPass#2026   (phụ huynh)
                  admin@example.com / AdminPass#2026  (vai trò admin — chỉ xem số liệu tổng hợp)
"""
import random
import sys
from datetime import timedelta

from sqlalchemy import select

from core.clock import utcnow
from core.config import settings
from core.security import (create_device_refresh_token, encrypt_field, generate_device_secret,
                           hash_password, hash_token)
from database import SessionLocal, init_db, reset_db
from models import Child, ChildRequest, Device, Event, Parent
from schemas import PolicyConfig
from services.audit import write_audit
from services.devices import secret_aad
from services.policy import create_policy_version, ensure_default_policy, normalize_config

DEMO_EMAIL, DEMO_PASSWORD = "demo@example.com", "DemoPass#2026"
ADMIN_EMAIL, ADMIN_PASSWORD = "admin@example.com", "AdminPass#2026"

# (loại sự kiện, subject) — toàn tên miền/ứng dụng công khai, trung tính
APPS = ["winword.exe", "chrome.exe", "scratch.exe", "calc.exe", "game-demo.exe"]
DOMAINS = {
    "education": ["wikipedia.org", "khanacademy.org", "vietjack.com", "hocmai.vn"],
    "entertainment": ["youtube.com", "tuoitre.vn", "vnexpress.net"],
    "games": ["roblox.com", "minecraft.net"],
    "blocked": ["blocked-test.example", "sample-blocked.example"],     # miền mô phỏng do nhóm tự đặt
}


def seed(reset: bool = False) -> None:
    # Windows mặc định ghi stdout bằng code page cũ (cp1258/cp437), cả khi stdout là console lẫn khi
    # bị chuyển hướng ra file (vd browser_smoke.py gọi seed() trong tiến trình con) -> in tiếng Việt
    # bị UnicodeEncodeError. Đặt ở đây (không chỉ ở __main__) để mọi cách gọi seed() đều an toàn.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if reset:
        reset_db()          # xóa mọi bảng + alembic_version, migrate lại từ đầu
    else:
        init_db()           # alembic upgrade head
    rnd = random.Random(2026)                   # cố định seed để dữ liệu lặp lại được
    with SessionLocal() as db:
        if db.scalar(select(Parent).where(Parent.email == DEMO_EMAIL)):
            print("Dữ liệu demo đã tồn tại (dùng --reset để tạo lại).")
            return

        parent = Parent(email=DEMO_EMAIL, hashed_password=hash_password(DEMO_PASSWORD))
        db.add(parent)
        db.add(Parent(email=ADMIN_EMAIL, hashed_password=hash_password(ADMIN_PASSWORD), role="admin"))
        db.flush()
        ensure_default_policy(db, parent.id)

        na, bao = Child(parent_id=parent.id, name="Bé Na (lớp 3)"), Child(parent_id=parent.id, name="Bé Bảo (lớp 5)")
        db.add_all([na, bao])
        db.flush()

        # Policy riêng cho bé Na: giới hạn chặt hơn + chặn game-demo.exe + 1 miền mô phỏng
        cfg = PolicyConfig(daily_quota={"weekday_minutes": 60, "weekend_minutes": 90},
                           apps={"blacklist": [{"name": "game-demo.exe"}]},
                           domains={"blacklist": ["blocked-test.example"], "blocked_categories": ["age_inappropriate", "games"]})
        old = ensure_default_policy(db, parent.id)
        pol = create_policy_version(db, parent.id, na.id, normalize_config(cfg))
        write_audit(db, user_id=parent.id, action="policy.update", ip_address="127.0.0.1",
                    old_value={"version": old.version, "config": old.config_data},
                    new_value={"version": pol.version, "child_id": na.id, "config": pol.config_data})

        # Thiết bị 1 & 2 đã ghép đôi (ghi sẵn bí mật để dev có thể thử)
        devices = []
        for child, name, fp in ((na, "Máy phòng khách", "seed-fingerprint-na-0001"),
                                (bao, "Laptop của Bảo", "seed-fingerprint-bao-0002")):
            d = Device(child_id=child.id, name=name, device_fingerprint=fp, is_active=True,
                       enrolled_at=utcnow(), last_seen_at=utcnow())
            db.add(d)
            db.flush()
            d.device_secret_enc = encrypt_field(generate_device_secret(), secret_aad(d.id))
            d.refresh_token_hash = hash_token(create_device_refresh_token(d.id))
            write_audit(db, user_id=parent.id, actor_type="device", action="device.enroll",
                        new_value={"device_id": d.id, "child_id": child.id}, ip_address="127.0.0.1")
            devices.append(d)

        # Thiết bị 3: đang chờ ghép, mã hợp lệ 10 phút kể từ lúc chạy seed
        pending = Device(child_id=bao.id, name="Máy chờ ghép", is_active=False, enrollment_code="ABCD2345",
                         enrollment_expires_at=utcnow() + timedelta(minutes=settings.enrollment_ttl_min))
        db.add(pending)

        # 7 ngày sự kiện
        now, n = utcnow().replace(minute=0, second=0, microsecond=0), 0
        for dev in devices:
            for day in range(7):
                for _ in range(rnd.randint(8, 14)):
                    ts = now - timedelta(days=day, hours=rnd.randint(0, 6), minutes=rnd.randint(0, 59))
                    kind = rnd.choice(["app", "app", "dom", "dom", "dom", "blocked"])
                    if kind == "app":
                        typ, subj = "app_stop", rnd.choice(APPS[:4])
                    elif kind == "dom":
                        typ, subj = "domain_query", rnd.choice(DOMAINS["education"] + DOMAINS["entertainment"] + DOMAINS["games"])
                    else:
                        typ, subj = "blocked_domain", rnd.choice(DOMAINS["blocked"])
                    n += 1
                    db.add(Event(device_id=dev.id, child_id=dev.child_id, type=typ, subject=subj,
                                 duration_sec=rnd.randint(30, 1800) if typ == "app_stop" else 0,
                                 timestamp=ts, received_at=ts, idempotency_key=f"seed-{dev.id}-{n:06d}"))
        # Yêu cầu của trẻ (NT3): 1 đang chờ, 1 đã được phản hồi
        db.add_all([
            ChildRequest(device_id=devices[0].id, child_id=na.id, type="more_time",
                         message="Con xin thêm 15 phút để làm xong bài Scratch ạ", status="pending",
                         created_at=now - timedelta(minutes=20)),
            ChildRequest(device_id=devices[1].id, child_id=bao.id, type="unblock", subject="sample-blocked.example",
                         message="Trang này cô giáo cho tìm tài liệu", status="denied",
                         parent_reply="Trang này chưa phù hợp, con dùng wikipedia.org nhé",
                         created_at=now - timedelta(days=1, hours=2), decided_at=now - timedelta(days=1, hours=1),
                         decided_by=parent.id),
        ])
        db.commit()
        print(f"Đã tạo: 1 phụ huynh + 1 admin, 2 trẻ, 3 thiết bị, {n} sự kiện, 2 yêu cầu của trẻ.")
        print(f"  Đăng nhập dashboard : {DEMO_EMAIL} / {DEMO_PASSWORD}")
        print(f"  Tài khoản admin     : {ADMIN_EMAIL} / {ADMIN_PASSWORD}")
        print("  Mã ghép đôi demo    : ABCD2345 (hiệu lực 10 phút)")


if __name__ == "__main__":
    seed(reset="--reset" in sys.argv)
