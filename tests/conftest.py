"""Cấu hình chung cho mọi bộ test Python trong /tests.

`tests/pytest.ini` chỉ được pytest dùng khi lệnh có đường dẫn trong tests/ (vd `python -m pytest tests/server`).
File này giúp cả lệnh trơn `python -m pytest` tại gốc dự án cũng chạy đúng:
  - đưa `server/` lên sys.path (server dùng import tuyệt đối kiểu `from core... import`) và gốc dự án (gói `agent`);
  - bỏ qua cảnh báo ngừng hỗ trợ của thư viện bên thứ ba (Starlette/httpx), không phải lỗi của mã nhóm.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for p in (ROOT / "server", ROOT):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

# tests/live/ là script nghiệm thu với service thật (cần admin), không phải test tự động
collect_ignore = ["live"]


def pytest_configure(config):
    config.addinivalue_line("filterwarnings", "ignore::DeprecationWarning")
    config.addinivalue_line("filterwarnings", r"ignore:Using `httpx` with `starlette\.testclient` is deprecated")
