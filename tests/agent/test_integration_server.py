"""Kịch bản TÍCH HỢP Agent ↔ OGK-Server thật (mã của Thắng trong ../server, không giả lập).

Server chạy bằng uvicorn trong cùng tiến trình test (HTTP thường trên 127.0.0.1, DB SQLite tạm). Agent dùng
đúng các lớp chạy thật: ServerClient, SyncManager, WsClient, Agent. Thiếu thư viện server -> tự bỏ qua.

  I1 ghép đôi + heartbeat + policy có HMAC (F4)          I5 token chỉ đọc cho Tray (H11)
  I2 ngoại tuyến -> gửi lô, gửi lại không đếm đôi (H9)   I6 gỡ cài đặt hợp pháp (H10)
  I3 lệnh khẩn qua WebSocket < 5 s + ACK (H4, F4)        I7 Agent đầy đủ: enroll qua IPC, chặn DNS,
  I4 refresh token xoay vòng (F5)                           sự kiện lên server, khóa máy < 5 s, gỡ
"""
import base64
import json
import os
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("uvicorn")
pytest.importorskip("passlib")
pytest.importorskip("jwt")

from agent.service import dnswire as dw                                        # noqa: E402
from agent.service import policy as pol                                        # noqa: E402
from agent.service.agent import Agent                                          # noqa: E402
from agent.service.api import ApiError, DeviceRevoked, NetworkError, ServerClient  # noqa: E402
from agent.service.apps import AppController                                   # noqa: E402
from agent.service.clock import TrustedClock                                   # noqa: E402
from agent.service.config import AgentConfig                                   # noqa: E402
from agent.service.domains import BLOCK                                        # noqa: E402
from agent.service.events import EventRecorder                                 # noqa: E402
from agent.service.ipc import IpcClient                                        # noqa: E402
from agent.service.store import LocalStore                                     # noqa: E402
from agent.service.sync import SyncManager                                     # noqa: E402
from agent.service.ws_client import WsClient                                   # noqa: E402

SERVER_DIR = Path(__file__).resolve().parents[2] / "server"
PASSWORD = "Mat-khau-phu-huynh-123"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("ogk_server")
    os.environ.update({
        "OGK_ENV": "dev", "OGK_DATABASE_URL": f"sqlite:///{tmp}/server.db",
        "OGK_JWT_SECRET": "agent-it-jwt-" + "x" * 32, "OGK_POLICY_HMAC_KEY": "agent-it-hmac-" + "y" * 32,
        "OGK_AES_KEY": base64.urlsafe_b64encode(b"k" * 32).decode(), "OGK_ARGON2_MEMORY_KIB": "8192",
        "OGK_RATE_LIMIT_LOGIN": "1000", "OGK_RATE_LIMIT_ENROLL": "1000", "OGK_DISABLE_RETENTION": "1",
    })
    sys.path.insert(0, str(SERVER_DIR))
    import uvicorn
    from main import app
    port = _free_port()
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    th = threading.Thread(target=srv.run, daemon=True)
    th.start()
    for _ in range(100):
        if srv.started:
            break
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}"
    srv.should_exit = True
    th.join(5)


def call(base: str, method: str, path: str, body=None, token=None) -> tuple[int, dict]:
    req = urllib.request.Request(base + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json",
                                          **({"Authorization": f"Bearer {token}"} if token else {})})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            raw = r.read()
            return r.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        raw = e.read()
        return e.code, json.loads(raw) if raw else {}


_counter = iter(range(1, 10_000))


@pytest.fixture
def family(server):
    """Phụ huynh mới + 1 con + mã ghép đôi 8 ký tự (đúng luồng dashboard)."""
    from core.ratelimit import limiter          # server giới hạn 5 lần đăng ký/phút/IP -> reset như conftest của server
    limiter.reset()
    email = f"ph{next(_counter)}-{time.time_ns()}@example.com"
    assert call(server, "POST", "/auth/parent/register", {"email": email, "password": PASSWORD})[0] == 201
    _, tok = call(server, "POST", "/auth/parent/login", {"email": email, "password": PASSWORD})
    token = tok["access_token"]
    _, child = call(server, "POST", "/children", {"name": "Bé Na"}, token)
    _, code = call(server, "POST", "/devices/enrollment-codes", {"child_id": child["id"]}, token)
    return {"base": server, "token": token, "child_id": child["id"], "code": code["enrollment_code"]}


def agent_cfg(base: str, tmp_path: Path) -> AgentConfig:
    return AgentConfig(data_dir=tmp_path, server_url=base, allow_insecure_http=True, heartbeat_sec=60,
                       dns_listen=["127.0.0.1"], dns_port=0, ipc_port=0, upstream_dns=["127.0.0.1:9"],
                       manage_network=False, require_tray=False, probe_enabled=False)


def enrolled_client(family, tmp_path) -> tuple[ServerClient, LocalStore]:
    store = LocalStore(tmp_path / "agent.db")
    client = ServerClient(agent_cfg(family["base"], tmp_path), store)
    client.enroll(family["code"], "f" * 64)
    return client, store


def make_sync(client, store, clock=None, **cb):
    got = {"policies": [], "commands": []}
    s = SyncManager(client, store, clock or TrustedClock(), interval=60, get_quota_used=lambda: 120,
                    get_policy_version=cb.get("version", lambda: 0),
                    on_policy=lambda p: got["policies"].append(p),
                    on_command=lambda c, via: got["commands"].append((c, via)),
                    on_clock_skew=lambda s: None, on_revoked=lambda: got.setdefault("revoked", True))
    return s, got


# ───────────────────────── I1 ─────────────────────────
def test_i1_enroll_heartbeat_and_signed_policy(family, tmp_path):
    client, store = enrolled_client(family, tmp_path)
    assert client.device_id and store.load_secrets()["device_secret"] == client.creds.device_secret
    assert ServerClient(agent_cfg(family["base"], tmp_path), store).enrolled          # nạp lại từ bộ đệm

    cfg = {"daily_quota": {"weekday_minutes": 3, "weekend_minutes": 3},
           "apps": {"blacklist": [{"name": "notepad.exe", "sha256": "a" * 64}]},
           "domains": {"blacklist": ["restricted-sim-01.example"], "blocked_categories": ["social_network"]}}
    st, _ = call(family["base"], "PUT", "/policies", {"child_id": family["child_id"], "config": cfg}, family["token"])
    assert st == 200
    clock = TrustedClock(wall=lambda: time.time() - 3 * 3600)          # đồng hồ máy bị lùi 3 giờ
    sync, got = make_sync(client, store, clock)
    assert sync.cycle()
    assert abs(clock.now() - time.time()) < 5                          # M6: đã căn theo server_time
    p = got["policies"][0]
    assert pol.verify(p, client.creds.device_secret, client.device_id)  # HMAC đúng như server ký
    assert pol.Policy.from_server(p).quota_seconds(clock.local(420)) == 180
    assert "tongdai111.vn" in p["config"]["domains"]["whitelist"]      # NT6 do server chèn
    p["config"]["daily_quota"]["weekday_minutes"] = 999
    assert not pol.verify(p, client.creds.device_secret, client.device_id)


# ───────────────────────── I2 ─────────────────────────
def test_i2_offline_queue_then_idempotent_batch_upload(family, tmp_path):
    client, store = enrolled_client(family, tmp_path)
    rec = EventRecorder(store, TrustedClock(), lambda: client.device_id, lambda: None)
    for i in range(7):
        rec.record("app_stop", "winword.exe", 60)
    rec.record("blocked_domain", "restricted-sim-01.example")

    dead_cfg = agent_cfg(f"http://127.0.0.1:{_free_port()}", tmp_path)        # "mất mạng"
    offline = ServerClient(dead_cfg, store)
    sync_off, _ = make_sync(offline, store)
    assert sync_off.cycle() is False and not sync_off.online
    assert store.queued_count() == 8                                          # sự kiện được giữ lại

    events = [e for _, e in store.peek_events()]
    sync_on, _ = make_sync(client, store)
    assert sync_on.cycle() and store.queued_count() == 0
    again = client.post_events(events)                                        # gửi lại cùng lô (mạng chập chờn)
    assert again == {"received": 8, "inserted": 0, "duplicates": 8}
    _, rows = call(family["base"], "GET", f"/devices/{client.device_id}/events", token=family["token"])
    assert len(rows["data"] if isinstance(rows, dict) and "data" in rows else rows) == 8


# ───────────────────────── I3 ─────────────────────────
def test_i3_websocket_lock_now_under_5_seconds_with_ack(family, tmp_path):
    client, store = enrolled_client(family, tmp_path)
    received, arrived = [], threading.Event()

    def on_msg(m):
        if m.get("type") == "command":
            received.append((time.monotonic(), m["command"]))
            arrived.set()

    ws = WsClient(client, on_msg, on_revoked=lambda: None)
    ws.start()
    try:
        assert ws.connected.wait(10)
        t0 = time.monotonic()
        st, cmd = call(family["base"], "POST", f"/devices/{client.device_id}/commands", {"type": "LOCK_NOW"},
                       family["token"])
        assert st == 201 and cmd["delivered_realtime"]
        assert arrived.wait(5)
        latency = received[0][0] - t0
        assert latency < 5 and received[0][1]["type"] == "LOCK_NOW"
        assert ws.ack([cmd["id"]])
        time.sleep(0.3)
        hb = client.heartbeat(0, 0)
        assert hb["pending_commands"] == []                     # đã ACK -> không giao lại
    finally:
        ws.stop()


# ───────────────────────── I4 ─────────────────────────
def test_i4_refresh_token_rotation(family, tmp_path):
    client, store = enrolled_client(family, tmp_path)
    old_refresh = client.creds.refresh_token
    client.creds.access_expires_at = 0                           # access token coi như hết hạn
    client.heartbeat(0, 0)                                       # tự refresh rồi gọi tiếp
    assert client.creds.refresh_token != old_refresh
    assert store.load_secrets()["refresh_token"] == client.creds.refresh_token     # đã lưu NGAY
    st, _ = call(family["base"], "POST", "/auth/refresh", {"refresh_token": old_refresh})
    assert st == 401                                             # token cũ bị vô hiệu


# ───────────────────────── I5 ─────────────────────────
def test_i5_child_view_token_is_read_only(family, tmp_path):
    client, store = enrolled_client(family, tmp_path)
    sync, _ = make_sync(client, store)
    tok = sync.child_view_token()
    assert sync.child_view_token() is tok                        # có cache
    did = client.device_id
    assert call(family["base"], "GET", f"/reports/device/{did}", token=tok["access_token"])[0] == 200
    assert call(family["base"], "POST", "/heartbeat",
                {"device_id": did, "current_quota_used": 0, "current_policy_version": 0},
                tok["access_token"])[0] == 403                   # Tray không giả làm Agent được


def test_i5b_stale_refresh_is_not_revocation(family, tmp_path):
    """401 khi refresh bằng token cũ (hoặc do lệch giờ) KHÔNG làm Agent bỏ ghép đôi; chỉ `device_revoked` mới vậy."""
    client, store = enrolled_client(family, tmp_path)
    stale = client.creds.refresh_token
    client.refresh()                                   # xoay vòng -> `stale` đã chết ở server
    good = client.creds.refresh_token
    client.creds.refresh_token = stale
    with pytest.raises(ApiError) as e:
        client.refresh()
    assert not isinstance(e.value, DeviceRevoked) and e.value.status == 401
    assert client.enrolled
    client.creds.refresh_token = good
    client.refresh()                                   # vẫn dùng tiếp được
    assert call(family["base"], "DELETE", f"/devices/{client.device_id}", token=family["token"])[0] == 204
    with pytest.raises(DeviceRevoked):
        client.refresh()


# ───────────────────────── I6 ─────────────────────────
def test_i6_legal_uninstall_requires_parent_password(family, tmp_path):
    client, _ = enrolled_client(family, tmp_path)
    with pytest.raises(ApiError) as e:
        client.uninstall("sai-mat-khau-roi")
    assert e.value.status == 401
    _, audit = call(family["base"], "GET", "/audit", token=family["token"])
    # một lần nhập sai = đúng MỘT lần bị tính vào bộ đếm khóa (không refresh rồi gửi lại)
    assert [a["action"] for a in audit].count("device.uninstall_failed") == 1
    assert client.uninstall(PASSWORD) == {"uninstall_authorized": True}
    with pytest.raises(DeviceRevoked):
        client.refresh()
    _, audit = call(family["base"], "GET", "/audit", token=family["token"])
    actions = [a["action"] for a in audit]
    assert "device.uninstall" in actions and "device.uninstall_failed" in actions


def test_unreachable_server_raises_network_error(tmp_path):
    client = ServerClient(agent_cfg(f"http://127.0.0.1:{_free_port()}", tmp_path), LocalStore(tmp_path / "x.db"))
    with pytest.raises(NetworkError):
        client.enroll("ABCD2345", "f" * 64)


# ───────────────────────── I7: Agent đầy đủ ─────────────────────────
def _wait(cond, timeout=10.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.05)
    return False


def test_i7_full_agent_end_to_end(family, tmp_path, classifier):
    base, token = family["base"], family["token"]
    cfg = {"domains": {"blacklist": ["restricted-sim-01.example"], "blocked_categories": ["social_network"]}}
    assert call(base, "PUT", "/policies", {"child_id": family["child_id"], "config": cfg}, token)[0] == 200

    cfg_a = agent_cfg(base, tmp_path)
    fake_apps = AppController(classifier, list_processes=lambda: [], kill=lambda p: False)   # không đụng máy thật
    agent = Agent(cfg_a, app_controller=fake_apps)
    th = threading.Thread(target=agent.run, daemon=True)
    th.start()
    try:
        assert _wait(lambda: hasattr(agent, "dns") and agent.dns and agent.dns.bound)
        cli = IpcClient.from_info("cli", cfg_a.ipc_info_path, timeout=20)
        assert cli.hello()["enrolled"] is False
        r = cli.post("/v1/enroll", {"code": family["code"]})
        assert r["enrolled"] is True
        assert _wait(lambda: agent.policy.version > 0)                            # policy đã tải + kiểm HMAC

        # DNS: miền bị chặn -> 0.0.0.0, Tray nhận lý do (NT4), sự kiện lên server
        tray = IpcClient.from_info("tray", cfg_a.ipc_info_path)
        assert "announce" in tray.hello()                                         # NT1: thông báo khởi động
        after = tray.wait_notifications(0, 0)["last"]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(3)
            s.sendto(dw.build_query("www.restricted-sim-01.example"), agent.dns.bound[0])
            assert dw.parse(s.recv(512)).answers[0].address == "0.0.0.0"
        note = None
        for _ in range(10):
            r = tray.wait_notifications(after, 5)
            after = r["last"]
            note = next((n for n in r["items"] if n.get("kind") == "blocked_domain"), None)
            if note:
                break
        assert note and note["subject"] == "restricted-sim-01.example" and note["reason"] == "blacklist" and note["message"]

        # Lệnh khẩn: phụ huynh bấm "Khóa ngay" -> Agent khóa trong < 5 s
        assert _wait(lambda: agent.ws.connected.is_set())
        t0 = time.monotonic()
        call(base, "POST", f"/devices/{agent.client.device_id}/commands", {"type": "LOCK_NOW"}, token)
        assert _wait(lambda: agent.decision and agent.decision.state == "locked", 5)
        assert time.monotonic() - t0 < 5
        call(base, "POST", f"/devices/{agent.client.device_id}/commands", {"type": "ADD_TIME_15M"}, token)
        call(base, "POST", f"/devices/{agent.client.device_id}/commands", {"type": "UNLOCK"}, token)
        assert _wait(lambda: agent.decision.state == "ok", 5)

        # F4 "tạm nghỉ của phụ huynh": PAUSE_2H tạm dừng mọi kiểm soát (không chặn miền), RESUME_CONTROL bật lại
        blocked = "www.restricted-sim-01.example"
        assert agent._filter.decide(blocked).action == BLOCK
        call(base, "POST", f"/devices/{agent.client.device_id}/commands", {"type": "PAUSE_2H"}, token)
        assert _wait(lambda: agent.decision.state == "paused", 5)
        assert agent._filter.decide(blocked).action != BLOCK
        paused = cli.get("/v1/status")
        assert paused["state"] == "paused" and paused["paused_until"]
        call(base, "POST", f"/devices/{agent.client.device_id}/commands", {"type": "RESUME_CONTROL"}, token)
        assert _wait(lambda: agent.decision.state == "ok", 5)
        assert agent._filter.decide(blocked).action == BLOCK
        _, audit = call(base, "GET", "/audit", token=token)
        assert {"PAUSE_2H", "RESUME_CONTROL"} <= {a["new_value"].get("type") for a in audit
                                                  if a["action"] == "command.send"}

        status = cli.get("/v1/status")
        assert status["enrolled"] and status["policy_version"] == agent.policy.version

        # Vinh: Tray thật lấy token qua IPC, đọc minh bạch và gửi lời nhắn bằng child-view.
        from agent.tray.controller import TrayController
        controller = TrayController(lambda: IpcClient.from_info("tray", cfg_a.ipc_info_path))
        child_info = controller.ipc("POST", "/v1/child-token")
        assert "server_cert_sha256" in child_info and "device_secret" not in child_info
        snapshot = controller.transparency()
        assert snapshot["policy"]["version"] == agent.policy.version
        sent = controller.request("more_time", message="Con xin làm xong bài")
        assert sent.request["status"] == "pending" and sent.event_recorded
        assert any(r["id"] == sent.request["id"] for r in controller.transparency()["requests"])

        agent.sync.trigger()                                                       # đẩy sự kiện lên ngay
        def server_types():
            _, rows = call(base, "GET", f"/devices/{agent.client.device_id}/events", token=token)
            return {e["type"] for e in rows}
        assert _wait(lambda: {"blocked_domain", "locked", "override_granted"} <= server_types(), 10)

        # Gỡ cài đặt hợp pháp qua IPC (như lệnh `python -m agent.service uninstall`)
        code, bad = cli.call("POST", "/v1/uninstall", {"parent_password": "khong-dung"})
        assert (code, bad) == (400, {"ok": False, "error": "wrong_password"})
        assert cli.post("/v1/uninstall", {"parent_password": PASSWORD})["ok"] is True
        th.join(10)
        assert agent.exit_reason == "uninstalled" and not agent.client.enrolled
    finally:
        agent.stop("test_end")
        th.join(10)
