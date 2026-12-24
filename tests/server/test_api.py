"""KỊCH BẢN TÍCH HỢP — gọi API thật qua TestClient (REST + WebSocket)."""
import hashlib
import hmac
import json
import time
from datetime import timedelta

import pytest
from starlette.websockets import WebSocketDisconnect

from core.clock import utcnow
from database import SessionLocal
from models import AuditLog, ChildRequest, Command, Device, Event, Policy
from tests.server.conftest import PASSWORD, auth, make_child, make_device, make_parent


def _event(key, subject="wikipedia.org", typ="domain_query", ts="2026-01-01T08:00:00Z", dur=5):
    return {"idempotency_key": key, "type": typ, "subject": subject, "duration_sec": dur, "timestamp": ts}


# ───────────── S1: Ghép đôi (enrollment) ─────────────
def test_s1_enrollment_flow_single_use_and_expiry(client):
    parent = make_parent(client)
    child = make_child(client, parent)

    r = client.post("/devices/enrollment-codes", json={"child_id": child}, headers=parent)
    code, dev_id = r.json()["enrollment_code"], r.json()["device_id"]
    assert len(code) == 8

    fp = "a" * 32
    r = client.post("/auth/enroll", json={"enrollment_code": code.lower(), "device_fingerprint": fp})  # không phân biệt hoa/thường
    assert r.status_code == 200
    body = r.json()
    assert body["device_id"] == dev_id and body["expires_in"] == 15 * 60     # access token 15 phút
    assert body["refresh_token"] and body["device_secret"]

    # Mã chỉ dùng MỘT lần
    again = client.post("/auth/enroll", json={"enrollment_code": code, "device_fingerprint": "b" * 32})
    assert again.status_code == 401

    # Mã hết hạn sau 10 phút -> bị từ chối với cùng thông điệp lỗi
    r2 = client.post("/devices/enrollment-codes", json={"child_id": child}, headers=parent).json()
    with SessionLocal() as db:
        d = db.get(Device, r2["device_id"])
        d.enrollment_expires_at = utcnow() - timedelta(seconds=1)
        db.commit()
    expired = client.post("/auth/enroll", json={"enrollment_code": r2["enrollment_code"], "device_fingerprint": "c" * 32})
    assert expired.status_code == 401 and expired.json()["detail"] == again.json()["detail"]

    # Mã sai -> cùng thông điệp (không có oracle)
    wrong = client.post("/auth/enroll", json={"enrollment_code": "ZZZZZZZZ", "device_fingerprint": "d" * 32})
    assert wrong.status_code == 401 and wrong.json()["detail"] == again.json()["detail"]


def test_s1b_expiry_window_is_10_minutes(client):
    parent = make_parent(client)
    child = make_child(client, parent)
    r = client.post("/devices/enrollment-codes", json={"child_id": child}, headers=parent).json()
    with SessionLocal() as db:
        d = db.get(Device, r["device_id"])
        delta = (d.enrollment_expires_at - utcnow()).total_seconds()
    assert 9 * 60 < delta <= 10 * 60


# ───────────── S2: Chống IDOR ─────────────
def test_s2_idor_between_parents_and_devices(client):
    pa, pb = make_parent(client, "a@example.com"), make_parent(client, "b@example.com")
    child_a, child_b = make_child(client, pa, "A"), make_child(client, pb, "B")
    dev_a = make_device(client, pa, child_a, "a" * 32)
    dev_b = make_device(client, pb, child_b, "b" * 32)

    # Phụ huynh B không đụng được tài nguyên của A (404, không phải 403 -> không lộ sự tồn tại)
    assert client.get(f"/policy/{dev_a['id']}", headers=pb).status_code == 404
    assert client.get(f"/devices/{dev_a['id']}/events", headers=pb).status_code == 404
    assert client.post(f"/devices/{dev_a['id']}/commands", json={"type": "LOCK_NOW"}, headers=pb).status_code == 404
    assert client.delete(f"/devices/{dev_a['id']}", headers=pb).status_code == 404
    assert client.post("/devices/enrollment-codes", json={"child_id": child_a}, headers=pb).status_code == 404
    assert client.delete(f"/children/{child_a}/events", headers=pb).status_code == 404
    assert client.put("/policies", json={"child_id": child_a, "config": {}}, headers=pb).status_code == 404
    assert client.get(f"/audit/device/{dev_a['id']}", headers=pb).status_code == 404
    assert [d["id"] for d in client.get("/devices", headers=pb).json()] == [dev_b["id"]]

    # Thiết bị B không lấy được policy của thiết bị A, và heartbeat giả device_id bị chặn
    assert client.get(f"/policy/{dev_a['id']}", headers=dev_b["headers"]).status_code == 404
    hb = {"device_id": dev_a["id"], "current_quota_used": 0, "current_policy_version": 0}
    assert client.post("/heartbeat", json=hb, headers=dev_b["headers"]).status_code == 403

    # Thiết bị không dùng được API của phụ huynh và ngược lại
    assert client.get("/children", headers=dev_a["headers"]).status_code == 403
    assert client.post("/heartbeat", json=hb, headers=pa).status_code == 403
    # Không token / token rác
    assert client.get("/children").status_code == 401
    assert client.get("/children", headers=auth("rac.rac.rac")).status_code == 401
    # Chủ sở hữu hợp lệ thì được
    assert client.get(f"/policy/{dev_a['id']}", headers=pa).status_code == 200
    assert client.get(f"/policy/{dev_a['id']}", headers=dev_a["headers"]).status_code == 200


# ───────────── S3: Heartbeat, policy, lệnh chờ ─────────────
def test_s3_heartbeat_policy_sync_and_pending_commands(client):
    parent = make_parent(client)
    child = make_child(client, parent)
    dev = make_device(client, parent, child)

    hb = lambda v, q=120: client.post("/heartbeat", headers=dev["headers"], json={
        "device_id": dev["id"], "current_quota_used": q, "current_policy_version": v}).json()

    first = hb(0)
    assert first["policy_outdated"] and first["latest_policy_version"] >= 1
    assert first["server_time"].endswith("Z") and first["pending_commands"] == []
    v = first["latest_policy_version"]
    assert hb(v)["policy_outdated"] is False

    # Phụ huynh đổi policy -> heartbeat kế tiếp báo lệch phiên bản
    cfg = {"daily_quota": {"weekday_minutes": 3, "weekend_minutes": 60}}
    r = client.put("/policies", json={"child_id": None, "config": cfg}, headers=parent)
    assert r.status_code == 200 and r.json()["version"] == v + 1
    assert hb(v)["policy_outdated"] and hb(v)["latest_policy_version"] == v + 1

    # Lệnh chờ: trả lại cho tới khi ACK
    cmd = client.post(f"/devices/{dev['id']}/commands", json={"type": "ADD_TIME_15M"}, headers=parent).json()
    assert cmd["delivered_realtime"] is False                       # chưa có WebSocket
    assert [c["id"] for c in hb(v + 1)["pending_commands"]] == [cmd["id"]]
    assert [c["id"] for c in hb(v + 1)["pending_commands"]] == [cmd["id"]]   # mất response vẫn gửi lại
    assert client.post("/commands/ack", json={"command_ids": [cmd["id"]]}, headers=dev["headers"]).json() == {"acked": 1}
    assert hb(v + 1)["pending_commands"] == []

    # Dashboard thấy quota đã dùng + phiên bản đang áp dụng
    d = client.get("/devices", headers=parent).json()[0]
    assert d["quota_used_sec"] == 120 and d["applied_policy_version"] == v + 1 and d["last_seen_at"]

    # Lệnh hết hạn (TTL) không được trả nữa
    c2 = client.post(f"/devices/{dev['id']}/commands", json={"type": "LOCK_NOW"}, headers=parent).json()
    with SessionLocal() as db:
        db.get(Command, c2["id"]).expires_at = utcnow() - timedelta(seconds=1)
        db.commit()
    assert hb(v + 1)["pending_commands"] == []


def test_s3b_policy_signature_contract_for_agent(client):
    """Mô phỏng Agent: tự dựng chuỗi chuẩn tắc và kiểm HMAC bằng device_secret."""
    parent = make_parent(client)
    dev = make_device(client, parent, make_child(client, parent))
    p = client.get(f"/policy/{dev['id']}", headers=dev["headers"]).json()
    msg = json.dumps({"config": p["config"], "device_id": p["device_id"], "version": p["version"]},
                     sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    expect = hmac.new(dev["secret"].encode(), msg, hashlib.sha256).hexdigest()
    assert hmac.compare_digest(expect, p["hmac_signature"])
    # Policy bị sửa trên đường truyền -> chữ ký không còn khớp
    p["config"]["daily_quota"]["weekday_minutes"] = 1440
    tampered = json.dumps({"config": p["config"], "device_id": p["device_id"], "version": p["version"]},
                          sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    assert not hmac.compare_digest(hmac.new(dev["secret"].encode(), tampered, hashlib.sha256).hexdigest(),
                                   p["hmac_signature"])


def test_s3c_db_tampering_is_detected_before_serving(client):
    parent = make_parent(client)
    dev = make_device(client, parent, make_child(client, parent))
    with SessionLocal() as db:        # kẻ tấn công sửa thẳng file SQLite
        pol = db.query(Policy).first()
        pol.config_data = {**pol.config_data, "grace_seconds": 600}
        db.commit()
    assert client.get(f"/policy/{dev['id']}", headers=dev["headers"]).status_code == 500


# ───────────── S4: Events, idempotency ─────────────
def test_s4_events_batch_idempotent_and_data_minimisation(client):
    parent = make_parent(client)
    child = make_child(client, parent)
    dev = make_device(client, parent, child)

    batch = {"events": [_event("evt-0000001"), _event("evt-0000002", "chrome.exe", "app_start"),
                        _event("evt-0000001")]}                       # trùng ngay trong lô
    r = client.post("/events", json=batch, headers=dev["headers"])
    assert r.json() == {"received": 3, "inserted": 2, "duplicates": 1}

    r = client.post("/events", json=batch, headers=dev["headers"])    # mạng chập chờn: gửi lại cả lô
    assert r.json() == {"received": 3, "inserted": 0, "duplicates": 3}
    with SessionLocal() as db:
        assert db.query(Event).count() == 2
        assert {e.child_id for e in db.query(Event)} == {child}       # child_id lấy từ thiết bị, không từ body

    # Khóa của thiết bị khác không bị "chiếm"
    dev2 = make_device(client, parent, child, "9" * 32)
    r = client.post("/events", json={"events": [_event("evt-0000001")]}, headers=dev2["headers"])
    assert r.json()["inserted"] == 1

    # NT2: URL đầy đủ / loại sự kiện lạ bị từ chối
    bad_url = client.post("/events", json={"events": [_event("evt-0000009", "https://x.com/a?b=1")]}, headers=dev["headers"])
    bad_type = client.post("/events", json={"events": [_event("evt-0000010", typ="keystroke")]}, headers=dev["headers"])
    assert bad_url.status_code == 422 and bad_type.status_code == 422
    # Phụ huynh xem được báo cáo
    ev = client.get(f"/devices/{dev['id']}/events", headers=parent).json()
    assert len(ev) == 2


# ───────────── S5: AuditLog khi đổi policy ─────────────
def test_s5_policy_change_is_audited_with_old_and_new(client):
    parent = make_parent(client)
    child = make_child(client, parent)
    dev = make_device(client, parent, child)

    cfg = {"daily_quota": {"weekday_minutes": 45, "weekend_minutes": 90}}
    assert client.put("/policies", json={"child_id": child, "config": cfg}, headers=parent).status_code == 200

    log = [a for a in client.get("/audit", headers=parent).json() if a["action"] == "policy.update"]
    assert len(log) == 1
    entry = log[0]
    assert entry["new_value"]["config"]["daily_quota"]["weekday_minutes"] == 45
    assert entry["old_value"]["config"]["daily_quota"]["weekday_minutes"] == 90      # giá trị mặc định cũ
    assert entry["ip_address"] and entry["user_id"]

    # Policy riêng của con được ưu tiên hơn policy mặc định
    p = client.get(f"/policy/{dev['id']}", headers=dev["headers"]).json()
    assert p["config"]["daily_quota"]["weekday_minutes"] == 45

    # NT5: trẻ xem được nhật ký đổi luật, nhưng không thấy IP & không thấy log đăng nhập
    child_view = client.get(f"/audit/device/{dev['id']}", headers=dev["headers"]).json()
    assert {a["action"] for a in child_view} <= {"policy.update", "command.send", "device.enroll", "device.revoke", "child.data_delete"}
    assert all(a["ip_address"] is None for a in child_view)
    assert any(a["action"] == "policy.update" for a in child_view)

    # NT6: không thể chặn miền miễn chặn vĩnh viễn
    bad = {"domains": {"blacklist": ["tongdai111.vn"]}}
    assert client.put("/policies", json={"child_id": None, "config": bad}, headers=parent).status_code == 422


# ───────────── S6: Đăng nhập, khóa tài khoản ─────────────
def test_s6_login_lockout_after_5_failures(client):
    make_parent(client, "lock@example.com")
    wrong = {"email": "lock@example.com", "password": "sai-mat-khau-1"}
    for _ in range(5):
        assert client.post("/auth/parent/login", json=wrong).status_code == 401
    # Đã khóa: ngay cả mật khẩu ĐÚNG cũng bị từ chối
    r = client.post("/auth/parent/login", json={"email": "lock@example.com", "password": PASSWORD})
    assert r.status_code == 429 and int(r.headers["Retry-After"]) > 0
    # Hết hạn khóa -> đăng nhập lại được
    with SessionLocal() as db:
        from models import Parent
        p = db.query(Parent).filter_by(email="lock@example.com").one()
        p.locked_until = utcnow() - timedelta(seconds=1)
        db.commit()
    assert client.post("/auth/parent/login", json={"email": "lock@example.com", "password": PASSWORD}).status_code == 200
    with SessionLocal() as db:
        assert db.query(AuditLog).filter_by(action="auth.lockout").count() == 1


def test_s6b_login_does_not_reveal_whether_email_exists(client):
    make_parent(client, "real@example.com")
    a = client.post("/auth/parent/login", json={"email": "real@example.com", "password": "sai-mat-khau-1"})
    b = client.post("/auth/parent/login", json={"email": "ghost@example.com", "password": "sai-mat-khau-1"})
    assert a.status_code == b.status_code == 401 and a.json() == b.json()
    assert client.post("/auth/parent/register", json={"email": "x@example.com", "password": "ngan"}).status_code == 422


# ───────────── S7: Refresh token & thu hồi thiết bị ─────────────
def test_s7_refresh_rotation_and_revocation(client):
    parent = make_parent(client)
    dev = make_device(client, parent, make_child(client, parent))

    assert client.post("/auth/refresh", json={"refresh_token": dev["access"]}).status_code == 401   # access ≠ refresh
    r = client.post("/auth/refresh", json={"refresh_token": dev["refresh"]})
    assert r.status_code == 200
    new = r.json()
    assert client.post("/auth/refresh", json={"refresh_token": dev["refresh"]}).status_code == 401  # token cũ đã bị xoay vòng
    assert client.get(f"/policy/{dev['id']}", headers=auth(new["access_token"])).status_code == 200
    # Refresh token không dùng làm Bearer được
    assert client.get(f"/policy/{dev['id']}", headers=auth(new["refresh_token"])).status_code == 401

    # Phụ huynh gỡ thiết bị -> access token còn hạn VÀ refresh token đều vô hiệu NGAY
    assert client.delete(f"/devices/{dev['id']}", headers=parent).status_code == 204
    assert client.get(f"/policy/{dev['id']}", headers=auth(new["access_token"])).status_code == 401
    assert client.post("/auth/refresh", json={"refresh_token": new["refresh_token"]}).status_code == 401
    assert client.post("/events", json={"events": [_event("evt-0000001")]}, headers=auth(new["access_token"])).status_code == 401


def test_s7b_refresh_detail_and_clock_rollback(client, monkeypatch):
    """Nghiệm thu M6 (2026-11-22): lùi đồng hồ 3 giờ làm server từ chối token "cấp ở tương lai" (iat) và Agent tự bỏ
    ghép đôi. Giờ: token iat tương lai vẫn hợp lệ; refresh chỉ trả `device_revoked` khi thiết bị thật sự bị thu hồi."""
    import core.security as sec
    from core.constants import DEVICE_REVOKED_DETAIL
    from datetime import datetime as real_dt

    parent = make_parent(client)
    dev = make_device(client, parent, make_child(client, parent))

    class Ahead(real_dt):            # đồng hồ lúc CẤP token đi trước 3 giờ = sau đó máy bị lùi giờ 3 giờ
        @classmethod
        def now(cls, tz=None):
            return real_dt.now(tz) + timedelta(hours=3)
    monkeypatch.setattr(sec, "datetime", Ahead)
    r = client.post("/auth/refresh", json={"refresh_token": dev["refresh"]})
    monkeypatch.setattr(sec, "datetime", real_dt)
    assert r.status_code == 200
    tok = r.json()
    assert client.get(f"/policy/{dev['id']}", headers=auth(tok["access_token"])).status_code == 200
    r2 = client.post("/auth/refresh", json={"refresh_token": tok["refresh_token"]})
    assert r2.status_code == 200

    # token cũ (đã xoay vòng): 401 nhưng KHÔNG phải "đã thu hồi"
    old = client.post("/auth/refresh", json={"refresh_token": tok["refresh_token"]})
    assert old.status_code == 401 and old.json()["detail"] != DEVICE_REVOKED_DETAIL
    # phụ huynh gỡ máy: 401 + detail device_revoked
    assert client.delete(f"/devices/{dev['id']}", headers=parent).status_code == 204
    rev = client.post("/auth/refresh", json={"refresh_token": r2.json()["refresh_token"]})
    assert rev.status_code == 401 and rev.json()["detail"] == DEVICE_REVOKED_DETAIL


# ───────────── S8: WebSocket ─────────────
def test_s8_websocket_realtime_command_under_5s(client):
    parent = make_parent(client)
    dev = make_device(client, parent, make_child(client, parent))
    with client.websocket_connect(f"/ws/device/{dev['id']}?token={dev['access']}") as ws:
        assert client.get("/devices", headers=parent).json()[0]["online"] is True
        t0 = time.monotonic()
        r = client.post(f"/devices/{dev['id']}/commands", json={"type": "LOCK_NOW"}, headers=parent)
        msg = ws.receive_json()
        latency = time.monotonic() - t0
        assert r.json()["delivered_realtime"] is True
        assert msg["type"] == "command" and msg["command"]["type"] == "LOCK_NOW"
        assert latency < 5, f"độ trễ {latency:.3f}s vượt ngưỡng 5s"
        print(f"\n[đo cục bộ] độ trễ đẩy lệnh WS: {latency*1000:.1f} ms")

        # Agent ACK qua WebSocket -> lệnh rời hàng đợi
        ws.send_json({"type": "ack", "command_ids": [msg["command"]["id"]]})
        ws.send_json({"type": "ping"})
        assert ws.receive_json() == {"type": "pong"}          # pong về sau ack => ack đã xử lý xong
        hb = client.post("/heartbeat", headers=dev["headers"],
                         json={"device_id": dev["id"], "current_quota_used": 0, "current_policy_version": 1}).json()
        assert hb["pending_commands"] == []

        # Đổi policy -> gợi ý cập nhật tức thì
        client.put("/policies", json={"child_id": None, "config": {}}, headers=parent)
        assert ws.receive_json()["type"] == "policy_updated"
    assert client.get("/devices", headers=parent).json()[0]["online"] is False


def test_s8b_websocket_rejects_bad_auth(client):
    parent = make_parent(client)
    child = make_child(client, parent)
    d1, d2 = make_device(client, parent, child, "1" * 32), make_device(client, parent, child, "2" * 32)
    for url in (f"/ws/device/{d1['id']}",                                        # thiếu token
                f"/ws/device/{d1['id']}?token=rac",                              # token rác
                f"/ws/device/{d1['id']}?token={d2['access']}",                   # token của thiết bị khác (IDOR)
                f"/ws/device/{d1['id']}?token={d1['refresh']}",                  # refresh token
                f"/ws/device/{d1['id']}?token={parent['Authorization'][7:]}"):   # token phụ huynh
        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect(url):
                pass
    client.delete(f"/devices/{d1['id']}", headers=parent)                         # thiết bị đã thu hồi
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect(f"/ws/device/{d1['id']}?token={d1['access']}"):
            pass


def test_s8c_pending_command_flushed_when_agent_reconnects(client):
    """Agent offline lúc phụ huynh bấm khóa -> vừa nối lại là nhận ngay lệnh tồn đọng."""
    parent = make_parent(client)
    dev = make_device(client, parent, make_child(client, parent))
    r = client.post(f"/devices/{dev['id']}/commands", json={"type": "LOCK_NOW"}, headers=parent).json()
    assert r["delivered_realtime"] is False
    with client.websocket_connect(f"/ws/device/{dev['id']}", headers={"Authorization": f"Bearer {dev['access']}"}) as ws:
        msg = ws.receive_json()
        assert msg["command"]["id"] == r["id"] and msg["command"]["type"] == "LOCK_NOW"


# ───────────── S9: Quyền riêng tư: xóa dữ liệu & retention ─────────────
def test_s9_delete_child_data_and_retention(client):
    from services.retention import purge_expired
    parent = make_parent(client)
    child = make_child(client, parent)
    dev = make_device(client, parent, child)
    client.post("/events", json={"events": [_event("evt-0000001"), _event("evt-0000002")]}, headers=dev["headers"])
    client.post("/requests", json={"type": "more_time", "message": "lời nhắn của con"}, headers=dev["headers"])

    # Retention 90 ngày: dòng nhận từ 91 ngày trước bị xóa, dòng mới giữ lại
    with SessionLocal() as db:
        db.query(Event).filter_by(idempotency_key="evt-0000001").one().received_at = utcnow() - timedelta(days=91)
        old_req = ChildRequest(device_id=dev["id"], child_id=child, type="more_time",
                               created_at=utcnow() - timedelta(days=91))
        db.add(old_req)
        db.commit()
        # AuditLog giữ 12 tháng: dòng 366 ngày trước bị xóa, dòng 300 ngày trước còn
        from models import AuditLog
        n_audit = db.query(AuditLog).count()
        db.add_all([AuditLog(user_id=None, actor_type="system", action="test.old", timestamp=utcnow() - timedelta(days=366)),
                    AuditLog(user_id=None, actor_type="system", action="test.keep", timestamp=utcnow() - timedelta(days=300))])
        db.commit()
        stats = purge_expired(db, 90)
        assert stats["events"] == 1 and stats["requests"] == 1 and stats["audit"] == 1
        assert db.query(Event).count() == 1 and db.query(ChildRequest).count() == 1   # yêu cầu mới vẫn còn
        assert db.query(AuditLog).count() == n_audit + 1

    # Nút "Xóa toàn bộ dữ liệu của con tôi"
    r = client.delete(f"/children/{child}/events", headers=parent)
    assert r.json() == {"deleted": 1}
    with SessionLocal() as db:
        assert db.query(Event).count() == 0
        assert db.query(ChildRequest).count() == 0             # lời nhắn của trẻ cũng bị xóa
    hb =client.post("/heartbeat", headers=dev["headers"],
                     json={"device_id": dev["id"], "current_quota_used": 0, "current_policy_version": 1}).json()
    assert [c["type"] for c in hb["pending_commands"]] == ["WIPE_LOCAL_DATA"]      # agent xóa bộ đệm cục bộ
