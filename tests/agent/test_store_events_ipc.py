"""H9 (bộ đệm ngoại tuyến), F3 (lược đồ sự kiện, tối thiểu dữ liệu), H11 (kênh IPC cho Tray)."""
import re

import pytest

from agent.service.clock import TrustedClock
from agent.service.events import EventRecorder, clean_subject
from agent.service.ipc import IpcClient, IpcServer, read_info, write_info
from agent.service.store import LocalStore

SERVER_KEY_RE = re.compile(r"^[A-Za-z0-9._:-]{8,100}$")      # schemas.EventIn.idempotency_key của server


def test_seq_is_monotonic_and_survives_restart(tmp_path):
    st = LocalStore(tmp_path / "a.db")
    assert [st.next_seq() for _ in range(3)] == [1, 2, 3]
    st.close()
    st = LocalStore(tmp_path / "a.db")
    assert st.next_seq() == 4


def test_event_queue_is_idempotent_and_ordered(tmp_path):
    st = LocalStore(tmp_path / "a.db")
    for i in range(5):
        st.enqueue({"idempotency_key": f"1-{i:08d}", "type": "app_start", "subject": "x.exe"})
    st.enqueue({"idempotency_key": "1-00000000", "type": "app_start", "subject": "x.exe"})   # trùng
    batch = st.peek_events(3)
    assert [e["idempotency_key"] for _, e in batch] == ["1-00000000", "1-00000001", "1-00000002"]
    st.delete_events([i for i, _ in batch])
    assert st.queued_count() == 2


def test_wipe_keeps_secrets_policy_and_seq(tmp_path):
    """WIPE_LOCAL_DATA xóa dữ liệu của trẻ nhưng máy vẫn hoạt động (bí mật, policy, số thứ tự còn nguyên)."""
    st = LocalStore(tmp_path / "a.db")
    st.save_secrets({"device_id": 1, "device_secret": "abc"})
    st.set("policy", {"version": 3})
    st.set("usage", {"used": 999})
    st.next_seq()
    st.enqueue({"idempotency_key": "1-00000001", "type": "app_start", "subject": "x"})
    st.wipe_child_data()
    assert st.queued_count() == 0 and st.get("usage") is None
    assert st.load_secrets()["device_secret"] == "abc" and st.get("policy") == {"version": 3}
    assert st.next_seq() == 2


def test_secrets_not_stored_as_plain_json(tmp_path):
    st = LocalStore(tmp_path / "a.db")
    st.save_secrets({"device_secret": "very-secret-value"})
    assert "very-secret-value" not in str(st.get("secrets"))
    assert st.load_secrets() == {"device_secret": "very-secret-value"}


def test_event_schema_and_minimisation(tmp_path):
    st = LocalStore(tmp_path / "a.db")
    wall = [1_800_000_000.0]
    clock = TrustedClock(wall=lambda: wall[0], mono=lambda: 5.0)
    rec = EventRecorder(st, clock, device_id=lambda: 7, policy_id=lambda: 3)
    wall[0] -= 3 * 3600                                       # trẻ chỉnh giờ Windows
    e = rec.record("blocked_domain", "https://evil.example/path?q=1")
    assert SERVER_KEY_RE.match(e["idempotency_key"]) and e["idempotency_key"] == "7-00000001"
    assert set(e) == {"idempotency_key", "type", "subject", "duration_sec", "timestamp", "policy_id"}
    assert "/" not in e["subject"] and "?" not in e["subject"]
    assert e["timestamp"] == "2027-01-15T08:00:00Z"           # giờ TIN CẬY, không bị lùi theo Windows
    with pytest.raises(ValueError):
        rec.record("keystroke", "x")                          # loại ngoài lược đồ F3 bị từ chối


def test_nothing_recorded_before_enrollment(tmp_path):
    """Chưa ghép đôi = chưa có sự đồng ý của cha mẹ (NĐ 13/2023) -> không ghi gì."""
    st = LocalStore(tmp_path / "a.db")
    rec = EventRecorder(st, TrustedClock(), device_id=lambda: None, policy_id=lambda: None)
    assert rec.record("app_start", "chrome.exe") is None and st.queued_count() == 0


def test_domain_query_throttled(tmp_path):
    st = LocalStore(tmp_path / "a.db")
    rec = EventRecorder(st, TrustedClock(), device_id=lambda: 1, policy_id=lambda: None)
    for _ in range(50):
        rec.record_throttled("dq:vnexpress.net", 600, "domain_query", "vnexpress.net")
    assert st.queued_count() == 1


def test_clean_subject():
    assert clean_subject("Game Demo.exe") == "Game_Demo.exe"
    assert clean_subject("   ") == "unknown"


# ───────────────────────── IPC: HTTP 127.0.0.1 + token cục bộ (đề mục 4.2) ─────────────────────────
@pytest.fixture
def ipc_server(tmp_path):
    def handler(caller, method, path, query, body):
        if path == "/v1/hello":
            return 200, {"device_id": 7, "role": caller.role}
        if path == "/v1/status":
            return 200, {"remaining_sec": 600}
        return 404, {"error": "not_found"}

    srv = IpcServer("127.0.0.1", 0, token="", handler=handler, verify_probe=lambda pid: False)
    srv.start()
    srv.token = write_info(tmp_path / "public" / "ipc.json", "127.0.0.1", srv.port)
    yield srv, tmp_path / "public" / "ipc.json"
    srv.stop()


def test_ipc_http_requires_local_token(ipc_server):
    srv, info = ipc_server
    with pytest.raises(PermissionError):
        IpcClient("tray", "127.0.0.1", srv.port, token="sai-token").hello()
    good = IpcClient.from_info("tray", info)
    assert good.hello() == {"device_id": 7, "role": "tray"}
    assert good.get("/v1/status")["remaining_sec"] == 600
    assert srv.alive("tray", 5) and not srv.alive("probe", 5)       # dùng để canh Tray (H12)
    assert read_info(info)["url"] == f"http://127.0.0.1:{srv.port}"


def test_ipc_rejects_dns_rebinding_host(ipc_server):
    """Trang web độc trỏ tên miền của nó về 127.0.0.1 (DNS rebinding) -> header Host sai -> bị từ chối."""
    import http.client
    srv, info = ipc_server
    conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
    conn.request("GET", "/v1/status", headers={"Host": "evil.example", "X-OGK-Role": "tray",
                                                "Authorization": f"Bearer {srv.token}"})
    assert conn.getresponse().status == 403


def test_ipc_long_polling_notifications(ipc_server):
    """Thông báo cho Tray: long-polling trả về NGAY khi có thông báo mới (không phải chờ hết 25 s)."""
    import threading
    import time
    srv, info = ipc_server
    tray = IpcClient.from_info("tray", info)
    first = srv.notify({"type": "notify", "kind": "warning", "minutes_left": 5})
    r = tray.wait_notifications(after=0, wait=1)
    assert r["last"] == first and r["items"][0]["kind"] == "warning"
    threading.Timer(0.3, lambda: srv.notify({"type": "notify", "kind": "locked"})).start()
    t0 = time.monotonic()
    r = tray.wait_notifications(after=first, wait=10)
    assert [n["kind"] for n in r["items"]] == ["locked"] and time.monotonic() - t0 < 3
    assert tray.wait_notifications(after=999, wait=0)["items"]       # service khởi động lại -> đọc lại từ đầu


def test_ipc_rejects_unknown_probe_and_keeps_token(ipc_server):
    """Báo 'thời gian rảnh' chỉ được nhận từ probe do service mở (chống trẻ tự báo 'đang rảnh')."""
    srv, info = ipc_server
    with pytest.raises(PermissionError):
        IpcClient.from_info("probe", info).post("/v1/probe", {"idle_sec": 9999})
    old = read_info(info)["token"]
    assert write_info(info, "127.0.0.1", srv.port) == old       # khởi động lại giữ token: Tray không bị ngắt
