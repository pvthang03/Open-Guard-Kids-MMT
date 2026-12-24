"""Cấu hình chung cho test của Agent (chạy được trên Linux/macOS/Windows, không cần quyền admin).

Chạy (tại thư mục gốc dự án):  python -m pytest tests/agent -v
Test tích hợp (test_integration_server.py) khởi động OGK-Server THẬT (thư mục server/ ở gốc dự án) trong cùng tiến
trình; nếu chưa cài thư viện của server thì các test đó tự bỏ qua.
"""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agent.service.domains import Classifier, default_classifier   # noqa: E402

DATA = Path(__file__).parent / "data"


@pytest.fixture(autouse=True)
def _no_real_acl(monkeypatch):
    """Không đặt ACL thật trong test.

    Trên Windows, `winsys.harden_dir` chỉ để lại SYSTEM + Administrators trên thư mục dữ liệu. Nếu pytest chạy bằng
    tài khoản thường (không elevated), chính tiến trình test sẽ bị khóa ra ngoài thư mục tmp của nó (lỗi `test_i7`
    trước đây). ACL thật được nghiệm thu khi cài service (tests/live/, kết quả tests/results/live/); muốn thử ACL thật trong test, chạy
    PowerShell Admin với `OGK_TEST_REAL_ACL=1`.
    """
    import os
    if os.environ.get("OGK_TEST_REAL_ACL") == "1":
        return
    from agent.service import winsys

    def fake_harden(path, users_can_read=False):
        Path(path).mkdir(parents=True, exist_ok=True)
        return False
    monkeypatch.setattr(winsys, "harden_dir", fake_harden)


@pytest.fixture(autouse=True)
def _no_real_session_control(monkeypatch):
    """Không bao giờ khóa / ngắt phiên Windows thật của người chạy test.

    Trên Windows, `winsys.lock_session` gọi WTSDisconnectSession -> màn hình của người đang chạy pytest bị khóa
    mỗi khi test gửi LOCK_NOW. Khi phiên đang bị ngắt, `active_console_session()` trả None khiến Agent bỏ qua sự
    kiện DNS -> test_i7 chập chờn. Trong test: phiên giả cố định = 1, khóa chỉ được ghi lại để kiểm tra.
    """
    from agent.service import winsys
    locks: list[int] = []
    monkeypatch.setattr(winsys, "active_console_session", lambda: 1)
    monkeypatch.setattr(winsys, "lock_session", lambda session_id: locks.append(session_id) or True)
    monkeypatch.setattr(winsys, "launch_in_session", lambda *a, **k: None)
    return locks


@pytest.fixture(scope="session")
def classifier() -> Classifier:
    return default_classifier()


@pytest.fixture
def data_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("OGK_AGENT_DATA", str(tmp_path))
    return tmp_path
