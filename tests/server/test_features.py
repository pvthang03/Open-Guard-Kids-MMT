"""KỊCH BẢN TÍCH HỢP (bổ sung v1.1) — yêu cầu của trẻ (NT3), báo cáo (F3/NT5), vai trò (F5),
đăng xuất hủy phiên (F5), gỡ cài đặt hợp pháp (F4), cô lập nhật ký giữa anh chị em."""
from datetime import timedelta

from core.clock import iso_z, utcnow
from database import SessionLocal
from models import AuditLog, Device, Parent, Policy
from tests.server.conftest import PASSWORD, auth, make_child, make_device, make_parent


def _ev(key, typ, subject, dur=0, minutes_ago=30):
    return {"idempotency_key": key, "type": typ, "subject": subject, "duration_sec": dur,
            "timestamp": iso_z(utcnow() - timedelta(minutes=minutes_ago))}


def _hb(client, dev, version=0):
    return client.post("/heartbeat", headers=dev["headers"], json={
        "device_id": dev["id"], "current_quota_used": 0, "current_policy_version": version}).json()


def _child_view(client, dev) -> dict:
    r = client.post("/auth/child-view-token", headers=dev["headers"])
    assert r.status_code == 200, r.text
    return auth(r.json()["access_token"])


# ───────────── S10: NT3 — "Xin thêm giờ" ─────────────
def test_s10_more_time_request_approved_creates_add_time_command(client):
    parent = make_parent(client)
    child = make_child(client, parent)
    dev = make_device(client, parent, child)
    tray = _child_view(client, dev)                      # Tray UI gửi bằng token chỉ đọc

    r = client.post("/requests", json={"type": "more_time", "message": "Con làm nốt bài toán ạ"}, headers=tray)
    assert r.status_code == 201, r.text
    req = r.json()
    assert req["status"] == "pending" and req["child_id"] == child

    pending = client.get("/requests?status=pending", headers=parent).json()
    assert [x["id"] for x in pending] == [req["id"]]

    with client.websocket_connect(f"/ws/device/{dev['id']}?token={dev['access']}") as ws:
        d = client.post(f"/requests/{req['id']}/decision",
                        json={"approve": True, "reply": "Được, thêm 15 phút nhé"}, headers=parent)
        assert d.status_code == 200, d.text
        assert d.json()["request"]["status"] == "approved" and d.json()["command_id"]
        first, second = ws.receive_json(), ws.receive_json()
        assert first["type"] == "request_decided" and first["request"]["parent_reply"] == "Được, thêm 15 phút nhé"
        assert second["type"] == "command" and second["command"]["type"] == "ADD_TIME_15M"

    # Dự phòng qua heartbeat (lệnh chưa ACK)
    assert [c["type"] for c in _hb(client, dev)["pending_commands"]] == ["ADD_TIME_15M"]
    # Trẻ thấy phản hồi; nhật ký có request.decide
    mine = client.get(f"/requests/device/{dev['id']}", headers=tray).json()
    assert mine[0]["status"] == "approved" and mine[0]["parent_reply"]
    assert any(a["action"] == "request.decide" for a in client.get(f"/audit/device/{dev['id']}", headers=tray).json())
    # Không phản hồi lại lần hai
    again = client.post(f"/requests/{req['id']}/decision", json={"approve": False}, headers=parent)
    assert again.status_code == 409


def test_s10b_unblock_request_approved_whitelists_domain_in_new_policy(client):
    parent = make_parent(client)
    child = make_child(client, parent)
    dev = make_device(client, parent, child)
    client.put("/policies", json={"child_id": child, "config": {"domains": {"blacklist": ["hoc-toan.example"]}}},
               headers=parent)
    v = client.get(f"/policy/{dev['id']}", headers=dev["headers"]).json()["version"]

    req = client.post("/requests", json={"type": "unblock", "subject": "Hoc-Toan.example"},
                      headers=dev["headers"]).json()
    assert req["subject"] == "hoc-toan.example"            # chuẩn hóa chữ thường
    d = client.post(f"/requests/{req['id']}/decision", json={"approve": True}, headers=parent).json()
    assert d["policy_version"] == v + 1

    hb = _hb(client, dev, v)
    assert hb["policy_outdated"] and hb["latest_policy_version"] == v + 1
    cfg = client.get(f"/policy/{dev['id']}", headers=dev["headers"]).json()["config"]
    assert "hoc-toan.example" in cfg["domains"]["whitelist"]
    assert "hoc-toan.example" not in cfg["domains"]["blacklist"]


def test_s10c_requests_are_validated_rate_limited_and_isolated(client):
    pa, pb = make_parent(client, "a@example.com"), make_parent(client, "b@example.com")
    dev = make_device(client, pa, make_child(client, pa))

    # unblock bắt buộc có subject; subject không được là URL (NT2)
    assert client.post("/requests", json={"type": "unblock"}, headers=dev["headers"]).status_code == 422
    assert client.post("/requests", json={"type": "unblock", "subject": "https://x.example/a"},
                       headers=dev["headers"]).status_code == 422
    # Phụ huynh không "giả" làm trẻ gửi yêu cầu
    assert client.post("/requests", json={"type": "more_time"}, headers=pa).status_code == 403

    ids = [client.post("/requests", json={"type": "more_time"}, headers=dev["headers"]).json()["id"]
           for _ in range(5)]
    # Chống spam: tối đa 5 yêu cầu đang chờ / thiết bị
    assert client.post("/requests", json={"type": "more_time"}, headers=dev["headers"]).status_code == 429

    # IDOR: phụ huynh B không thấy/không duyệt được yêu cầu của nhà A
    assert client.get("/requests", headers=pb).json() == []
    assert client.post(f"/requests/{ids[0]}/decision", json={"approve": True}, headers=pb).status_code == 404
    assert client.get(f"/requests/device/{dev['id']}", headers=pb).status_code == 404


# ───────────── S11: F3 / NT5 — báo cáo ─────────────
def test_s11_reports_aggregate_and_child_sees_same_data(client):
    pa, pb = make_parent(client, "a@example.com"), make_parent(client, "b@example.com")
    child = make_child(client, pa)
    dev = make_device(client, pa, child)
    batch = [
        _ev("rep-000001", "app_stop", "winword.exe", 1800),
        _ev("rep-000002", "app_stop", "winword.exe", 600),
        _ev("rep-000003", "app_stop", "scratch.exe", 1200),
        _ev("rep-000004", "app_stop", "=cmd|calc", 60),                       # thử CSV injection
        _ev("rep-000005", "domain_query", "wikipedia.org"),
        _ev("rep-000006", "domain_query", "wikipedia.org"),
        _ev("rep-000007", "domain_query", "khanacademy.org"),
        _ev("rep-000008", "blocked_domain", "blocked-test.example"),
        _ev("rep-000009", "blocked_app", "game-demo.exe"),
        _ev("rep-000010", "app_stop", "old.exe", 999, minutes_ago=60 * 24 * 10),   # ngoài khoảng 7 ngày
    ]
    assert client.post("/events", json={"events": batch}, headers=dev["headers"]).json()["inserted"] == 10
    client.post("/requests", json={"type": "more_time"}, headers=dev["headers"])

    r = client.get(f"/reports/children/{child}?days=7", headers=pa)
    assert r.status_code == 200, r.text
    rep = r.json()
    assert len(rep["daily"]) == 7 and rep["tz_offset_minutes"] == 420
    assert rep["total_usage_minutes"] == 61.0                                  # (1800+600+1200+60)/60
    assert rep["top_apps"][0] == {"subject": "winword.exe", "count": 2, "minutes": 40.0}
    assert "old.exe" not in {a["subject"] for a in rep["top_apps"]}
    assert rep["top_domains"][0]["subject"] == "wikipedia.org" and rep["top_domains"][0]["count"] == 2
    assert rep["blocked"] == {"blocked_app": 1, "blocked_domain": 1}
    assert sum(d["blocked_count"] for d in rep["daily"]) == 2
    assert len(rep["requests"]) == 1

    # NT5: trẻ (token child-view) xem đúng cùng số liệu
    tray = _child_view(client, dev)
    kid = client.get(f"/reports/device/{dev['id']}?days=7", headers=tray).json()
    assert kid["total_usage_minutes"] == rep["total_usage_minutes"] and kid["top_apps"] == rep["top_apps"]

    # CSV: có BOM + header, ô nguy hiểm bị vô hiệu hóa, có ghi nhật ký xuất dữ liệu
    csv = client.get(f"/reports/children/{child}/export.csv?days=7", headers=pa)
    assert csv.status_code == 200 and csv.headers["content-type"].startswith("text/csv")
    text = csv.content.decode("utf-8-sig")
    assert text.splitlines()[0] == "date,type,subject,count,duration_minutes"
    assert "'=cmd|calc" in text and ",=cmd" not in text
    assert any(a["action"] == "report.export" for a in client.get("/audit", headers=pa).json())

    # IDOR
    assert client.get(f"/reports/children/{child}", headers=pb).status_code == 404
    assert client.get(f"/reports/children/{child}/export.csv", headers=pb).status_code == 404
    assert client.get(f"/reports/device/{dev['id']}", headers=pb).status_code == 404


# ───────────── S12: F5 — vai trò child-view & admin ─────────────
def test_s12_child_view_role_is_read_only(client):
    parent = make_parent(client)
    child = make_child(client, parent)
    dev, other = make_device(client, parent, child, "1" * 32), make_device(client, parent, child, "2" * 32)
    tray = _child_view(client, dev)

    # Đọc được: luật đang áp dụng, nhật ký, báo cáo của CHÍNH máy mình
    assert client.get(f"/policy/{dev['id']}", headers=tray).status_code == 200
    assert client.get(f"/audit/device/{dev['id']}", headers=tray).status_code == 200
    assert client.get(f"/reports/device/{dev['id']}", headers=tray).status_code == 200
    # KHÔNG làm được việc của Agent / phụ huynh
    hb = {"device_id": dev["id"], "current_quota_used": 0, "current_policy_version": 0}
    assert client.post("/heartbeat", json=hb, headers=tray).status_code == 403
    assert client.post("/events", json={"events": [_ev("cv-0000001", "app_stop", "x.exe")]},
                       headers=tray).status_code == 403
    assert client.post("/commands/ack", json={"command_ids": [1]}, headers=tray).status_code == 403
    assert client.post("/auth/child-view-token", headers=tray).status_code == 403   # không tự gia hạn
    assert client.get("/children", headers=tray).status_code == 403
    assert client.get(f"/policy/{other['id']}", headers=tray).status_code == 404     # máy khác
    # Thiết bị bị gỡ -> token child-view cũng chết ngay
    client.delete(f"/devices/{dev['id']}", headers=parent)
    assert client.get(f"/policy/{dev['id']}", headers=tray).status_code == 401


def test_s12b_admin_sees_only_aggregates_and_integrity(client):
    pa = make_parent(client, "a@example.com")
    child = make_child(client, pa)
    make_device(client, pa, child)
    make_parent(client, "root@example.com")
    with SessionLocal() as db:
        db.query(Parent).filter_by(email="root@example.com").one().role = "admin"
        db.commit()
    admin = auth(client.post("/auth/parent/login", json={"email": "root@example.com", "password": PASSWORD})
                 .json()["access_token"])

    assert client.get("/admin/overview", headers=pa).status_code == 403          # phụ huynh thường
    ov = client.get("/admin/overview", headers=admin).json()
    assert ov["parents"] == 2 and ov["children"] == 1 and ov["devices_active"] == 1
    assert ov["policies_integrity_failed"] == []

    with SessionLocal() as db:                                                 # ai đó sửa thẳng DB
        pol = db.query(Policy).first()
        pol.config_data = {**pol.config_data, "grace_seconds": 599}
        db.commit()
        tampered_id = pol.id
    assert client.get("/admin/overview", headers=admin).json()["policies_integrity_failed"] == [tampered_id]

    # Tối thiểu dữ liệu: admin KHÔNG đọc được dữ liệu của gia đình khác
    assert client.get(f"/reports/children/{child}", headers=admin).status_code == 404
    assert client.post("/admin/retention/run", headers=admin).status_code == 200

    # Hạ quyền admin có hiệu lực ngay với token đang dùng
    with SessionLocal() as db:
        db.query(Parent).filter_by(email="root@example.com").one().role = "parent"
        db.commit()
    assert client.get("/admin/overview", headers=admin).status_code == 401


# ───────────── S13: F5 — đăng xuất hủy phiên phía server ─────────────
def test_s13_logout_revokes_tokens_server_side(client):
    t1 = make_parent(client)
    t2 = auth(client.post("/auth/parent/login", json={"email": "phuhuynh@example.com", "password": PASSWORD})
              .json()["access_token"])
    assert client.get("/children", headers=t1).status_code == 200
    assert client.post("/auth/parent/logout", headers=t1).status_code == 204
    # Mọi phiên (cả trình duyệt khác) mất hiệu lực ngay dù JWT chưa hết hạn
    assert client.get("/children", headers=t1).status_code == 401
    assert client.get("/children", headers=t2).status_code == 401
    t3 = auth(client.post("/auth/parent/login", json={"email": "phuhuynh@example.com", "password": PASSWORD})
              .json()["access_token"])
    assert client.get("/children", headers=t3).status_code == 200


# ───────────── S14: F4 — gỡ cài đặt hợp pháp ─────────────
def test_s14_legal_uninstall_requires_parent_password_and_is_logged(client):
    parent = make_parent(client)
    dev = make_device(client, parent, make_child(client, parent))

    bad = client.post("/devices/self/uninstall", json={"parent_password": "doan-bua-123"}, headers=dev["headers"])
    assert bad.status_code == 401
    assert client.get(f"/policy/{dev['id']}", headers=dev["headers"]).status_code == 200   # vẫn hoạt động

    ok = client.post("/devices/self/uninstall", json={"parent_password": PASSWORD}, headers=dev["headers"])
    assert ok.status_code == 200 and ok.json() == {"uninstall_authorized": True}
    assert client.get(f"/policy/{dev['id']}", headers=dev["headers"]).status_code == 401   # đã thu hồi
    with SessionLocal() as db:
        assert db.get(Device, dev["id"]).is_active is False
        actions = [a.action for a in db.query(AuditLog)]
    assert "device.uninstall_failed" in actions and "device.uninstall" in actions


def test_s14b_uninstall_shares_lockout_with_login(client):
    """Trẻ không thể dùng màn hình gỡ cài đặt để dò mật khẩu phụ huynh."""
    parent = make_parent(client)
    dev = make_device(client, parent, make_child(client, parent))
    for _ in range(5):
        client.post("/devices/self/uninstall", json={"parent_password": "doan-bua-123"}, headers=dev["headers"])
    assert client.post("/devices/self/uninstall", json={"parent_password": PASSWORD},
                       headers=dev["headers"]).status_code == 429
    assert client.post("/auth/parent/login", json={"email": "phuhuynh@example.com", "password": PASSWORD}
                       ).status_code == 429


# ───────────── S15: NT5 + quyền riêng tư giữa anh chị em ─────────────
def test_s15_child_audit_view_only_shows_own_rules(client):
    parent = make_parent(client)
    na, bao = make_child(client, parent, "Na"), make_child(client, parent, "Bao")
    dev_na, dev_bao = make_device(client, parent, na, "1" * 32), make_device(client, parent, bao, "2" * 32)

    client.put("/policies", json={"child_id": bao, "config": {"daily_quota": {"weekday_minutes": 30}}}, headers=parent)
    client.put("/policies", json={"child_id": None, "config": {}}, headers=parent)       # policy chung
    client.post(f"/devices/{dev_bao['id']}/commands", json={"type": "LOCK_NOW"}, headers=parent)

    na_view = client.get(f"/audit/device/{dev_na['id']}", headers=dev_na["headers"]).json()
    bao_view = client.get(f"/audit/device/{dev_bao['id']}", headers=dev_bao["headers"]).json()
    na_policy = [a for a in na_view if a["action"] == "policy.update"]
    assert [a["new_value"]["child_id"] for a in na_policy] == [None]                   # chỉ thấy policy chung
    assert not any(a["action"] == "command.send" for a in na_view)                     # không thấy lệnh khóa máy Bảo
    assert {a["new_value"]["child_id"] for a in bao_view if a["action"] == "policy.update"} == {bao, None}
    assert any(a["action"] == "command.send" for a in bao_view)


def test_s16_dashboard_cookie_session_httponly_csrf_12h(client):
    """F5 "Phiên làm việc": cookie HttpOnly + Secure + SameSite=Lax, hạn 12 giờ, CSRF cho thao tác ghi,
    đăng xuất hủy phiên phía máy chủ. Dùng client riêng qua HTTPS để cookie không lẫn sang test khác."""
    from fastapi.testclient import TestClient
    from main import app

    make_parent(client)
    web = TestClient(app, base_url="https://testserver")
    r = web.post("/auth/session", json={"email": "phuhuynh@example.com", "password": PASSWORD})
    assert r.status_code == 200, r.text
    body = r.json()
    assert "access_token" not in body and body["csrf_token"] and body["expires_in"] == 12 * 3600
    cookie = r.headers["set-cookie"].lower()
    for flag in ("ogk_session=", "httponly", "secure", "samesite=lax", "max-age=43200", "path=/"):
        assert flag in cookie, cookie
    csrf = {"X-CSRF-Token": body["csrf_token"]}

    # Đọc bằng cookie, không cần header Authorization; tải lại trang lấy lại được mã CSRF
    assert web.get("/children").status_code == 200
    again = web.get("/auth/session")
    assert again.status_code == 200 and again.json()["csrf_token"] == body["csrf_token"]

    # Ghi: thiếu hoặc sai CSRF -> 403; đúng -> 201
    assert web.post("/children", json={"name": "Bé Na"}).status_code == 403
    assert web.post("/children", json={"name": "Bé Na"}, headers={"X-CSRF-Token": "sai"}).status_code == 403
    assert web.post("/children", json={"name": "Bé Na"}, headers=csrf).status_code == 201

    # Đăng xuất: xóa cookie + hủy phiên phía server (cookie cũ gửi lại vẫn bị từ chối)
    old = web.cookies.get("ogk_session")
    assert web.delete("/auth/session").status_code == 403          # đăng xuất cũng là thao tác ghi
    r = web.delete("/auth/session", headers=csrf)
    assert r.status_code == 204 and "ogk_session=" in r.headers["set-cookie"]
    replay = TestClient(app, base_url="https://testserver", cookies={"ogk_session": old})
    assert replay.get("/children").status_code == 401

    # Token thiết bị không được dùng như cookie phiên
    headers = make_parent(client, "khac@example.com")
    dev = make_device(client, headers, make_child(client, headers))
    fake = TestClient(app, base_url="https://testserver", cookies={"ogk_session": dev["access"]})
    assert fake.get(f"/policy/{dev['id']}").status_code == 401


def test_s17_totp_two_factor_login_replay_and_lockout(client):
    """F5 điểm cộng: TOTP (RFC 6238). Bật cần mã đúng; đăng nhập cần mã; mã đã dùng không dùng lại được;
    mã sai tính vào ngưỡng khóa 5 lần; tắt cần cả mật khẩu và mã; mọi bước có AuditLog."""
    import time as _time
    from core import totp
    email = "haibuoc@example.com"
    headers = make_parent(client, email)
    r = client.post("/auth/totp/setup", headers=headers)
    assert r.status_code == 200 and r.json()["otpauth_uri"].startswith("otpauth://totp/")
    secret = r.json()["secret"]
    assert client.post("/auth/totp/enable", json={"code": "000000" if totp.totp(secret) != "000000" else "111111"},
                       headers=headers).status_code == 400
    # dùng mã của bước TRƯỚC (trong cửa sổ ±1) để mã hiện tại còn dùng được cho lần đăng nhập
    assert client.post("/auth/totp/enable", json={"code": totp.totp(secret, _time.time() - 30)},
                       headers=headers).status_code == 200
    assert client.get("/auth/session", headers=headers).status_code == 400   # Bearer không phải phiên cookie

    login = {"email": email, "password": PASSWORD}
    r = client.post("/auth/parent/login", json=login)
    assert r.status_code == 401 and r.headers.get("x-ogk-2fa") == "required"
    code = totp.totp(secret)
    assert client.post("/auth/parent/login", json={**login, "otp": code}).status_code == 200
    assert client.post("/auth/parent/login", json={**login, "otp": code}).status_code == 401   # chống phát lại

    # Biết mật khẩu nhưng dò mã: vẫn bị khóa sau 5 lần sai (đếm cả lần phát lại ở trên)
    for _ in range(4):
        client.post("/auth/parent/login", json={**login, "otp": "123456"})
    assert client.post("/auth/parent/login", json={**login, "otp": totp.totp(secret, _time.time() + 30)}).status_code == 429

    with SessionLocal() as db:
        parent = db.query(Parent).filter_by(email=email).one()
        assert parent.totp_secret_enc and secret not in parent.totp_secret_enc          # bí mật lưu đã mã hóa
        parent.locked_until = None
        db.commit()
        actions = {a.action for a in db.query(AuditLog).filter_by(user_id=parent.id)}
    assert {"auth.totp_enable", "auth.totp_failed", "auth.lockout"} <= actions

    # Tắt 2 bước: sai mật khẩu -> 401; đúng mật khẩu + mã -> tắt, đăng nhập lại không cần mã
    assert client.post("/auth/totp/disable", json={"password": "sai-mat-khau-1", "code": totp.totp(secret)},
                       headers=headers).status_code == 401
    r = client.post("/auth/totp/disable", json={"password": PASSWORD, "code": totp.totp(secret, _time.time() + 30)},
                    headers=headers)
    assert r.status_code == 200 and r.json()["totp_enabled"] is False
    assert client.post("/auth/parent/login", json=login).status_code == 200


def test_s17b_totp_matches_rfc6238_vectors():
    """Vector chuẩn RFC 6238 phụ lục B (SHA1, khóa ASCII '12345678901234567890', 8 chữ số -> lấy 6 số cuối)."""
    import base64
    from core import totp
    secret = base64.b32encode(b"12345678901234567890").decode()
    for t, expected8 in ((59, "94287082"), (1111111109, "07081804"), (1234567890, "89005924"),
                         (2000000000, "69279037")):
        assert totp.totp(secret, t) == expected8[-6:]
    assert totp.verify(secret, totp.totp(secret, 1234567890), now=1234567890 + 29) is not None
    assert totp.verify(secret, totp.totp(secret, 1234567890), now=1234567890 + 95) is None


def test_s18_task_reward_flow_child_claims_parent_rewards(client):
    """F1 CÓ THÌ TỐT: phụ huynh giao nhiệm vụ 30 phút -> trẻ (child-view) báo xong -> phụ huynh thưởng ->
    2 lệnh ADD_TIME_15M cho máy của trẻ; trẻ xem được trong nhật ký; chống IDOR giữa các gia đình."""
    headers = make_parent(client)
    child = make_child(client, headers)
    dev = make_device(client, headers, child)
    r = client.post("/tasks", json={"child_id": child, "title": "  Làm xong bài tập toán ", "reward_minutes": 30},
                    headers=headers)
    assert r.status_code == 201 and r.json()["title"] == "Làm xong bài tập toán" and r.json()["status"] == "open"
    task = r.json()["id"]
    assert client.post("/tasks", json={"child_id": child, "title": "x", "reward_minutes": 20},
                       headers=headers).status_code == 422                    # chỉ 15/30/45/60

    # Trẻ xem và báo xong bằng token child-view (Tray UI)
    view = auth(client.post("/auth/child-view-token", headers=dev["headers"]).json()["access_token"])
    assert [t["id"] for t in client.get(f"/tasks/device/{dev['id']}", headers=view).json()] == [task]
    assert client.post(f"/tasks/{task}/claim", headers=view).json()["status"] == "claimed"
    assert client.post(f"/tasks/{task}/claim", headers=view).status_code == 409
    assert client.post(f"/tasks/{task}/reward", headers=view).status_code == 403   # trẻ không tự thưởng

    # Gia đình khác không thấy / không thưởng được
    other = make_parent(client, "khac@example.com")
    assert client.post(f"/tasks/{task}/reward", headers=other).status_code == 404
    assert client.get("/tasks", headers=other).json() == []

    r = client.post(f"/tasks/{task}/reward", headers=headers)
    assert r.status_code == 200 and r.json()["status"] == "rewarded" and len(r.json()["command_ids"]) == 2
    hb = client.post("/heartbeat", json={"device_id": dev["id"], "current_quota_used": 0, "current_policy_version": 0},
                     headers=dev["headers"]).json()
    assert [c["type"] for c in hb["pending_commands"]] == ["ADD_TIME_15M", "ADD_TIME_15M"]
    assert client.post(f"/tasks/{task}/reward", headers=headers).status_code == 409   # không thưởng 2 lần

    seen = {a["action"] for a in client.get(f"/audit/device/{dev['id']}", headers=view).json()}
    assert {"task.create", "task.claim", "task.reward"} <= seen


def test_s19_delete_parent_account_removes_all_family_data(client):
    """PRIVACY quyền được xóa: xóa tài khoản kéo theo con, thiết bị, policy, sự kiện, yêu cầu, nhiệm vụ, audit của
    gia đình; token thiết bị chết ngay; gia đình khác không bị ảnh hưởng; cần mật khẩu + câu xác nhận."""
    from models import Child, ChildRequest, Event, Task
    headers = make_parent(client)
    child = make_child(client, headers)
    dev = make_device(client, headers, child)
    client.post("/events", json={"events": [{"idempotency_key": "del-0000001", "type": "app_start",
                                             "subject": "scratch.exe", "timestamp": iso_z(utcnow())}]},
                headers=dev["headers"])
    client.post("/requests", json={"type": "more_time", "message": "con xin"}, headers=dev["headers"])
    client.post("/tasks", json={"child_id": child, "title": "Đọc sách", "reward_minutes": 15}, headers=headers)
    other = make_parent(client, "khac@example.com")
    other_child = make_child(client, other, "Bé Bảo")

    body = {"password": PASSWORD, "confirm": "XOA TAI KHOAN"}
    assert client.post("/auth/account/delete", json={**body, "confirm": "ok"}, headers=headers).status_code == 422
    assert client.post("/auth/account/delete", json={**body, "password": "sai-mat-khau-1"},
                       headers=headers).status_code == 401
    r = client.post("/auth/account/delete", json=body, headers=headers)
    assert r.status_code == 200 and r.json() == {"children": 1, "devices": 1, "events": 1}

    assert client.get("/children", headers=headers).status_code == 401                 # tài khoản không còn
    assert client.post("/heartbeat", json={"device_id": dev["id"], "current_quota_used": 0,
                                           "current_policy_version": 0}, headers=dev["headers"]).status_code == 401
    assert client.post("/auth/parent/login", json={"email": "phuhuynh@example.com",
                                                   "password": PASSWORD}).status_code == 401
    with SessionLocal() as db:
        assert db.query(Device).count() == 0 and db.query(Event).count() == 0
        assert db.query(ChildRequest).count() == 0 and db.query(Task).count() == 0
        assert [c.id for c in db.query(Child)] == [other_child]                        # nhà khác còn nguyên
        assert db.query(Parent).count() == 1
        rows = db.query(AuditLog).filter(AuditLog.user_id.is_(None)).all()
        assert [a.action for a in rows] == ["parent.account_delete"]
        assert "phuhuynh" not in str(rows[0].new_value)                                 # không giữ dữ liệu cá nhân
