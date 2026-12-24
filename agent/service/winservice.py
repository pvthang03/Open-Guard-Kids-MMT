"""Vỏ Windows Service (pywin32) cho OGK-Agent — chạy dưới tài khoản LocalSystem (H1).

pythonservice.exe (của pywin32) nạp file này như một module ĐỨNG RIÊNG (tên "winservice"), không phải
"agent.service.winservice". Vì vậy file này tự thêm thư mục gốc vào sys.path rồi import TUYỆT ĐỐI
`agent.service.*` — các module còn lại dùng import tương đối bình thường.

Service nhận thêm hai loại thông báo của SCM ngoài Start/Stop:
  SERVICE_CONTROL_SESSIONCHANGE  đăng nhập / đăng xuất / KHÓA / MỞ KHÓA màn hình
                                 -> không tính giờ khi máy khóa (F1), khóa lại nếu trẻ mở khi hết giờ
  SERVICE_CONTROL_POWEREVENT     ngủ / thức (bộ đếm đã tự bỏ qua quãng ngủ nhờ phát hiện khoảng trống)

Recovery Options (đặt lúc cài, xem __main__.install): Agent chết bất thường -> SCM khởi động lại sau 5 s,
5 s, rồi 30 s; bộ đếm lỗi reset sau 1 ngày. Agent TỰ DỪNG có chủ đích (gỡ cài đặt, không hiện được
biểu tượng) thì thoát với mã 0 -> SCM KHÔNG khởi động lại.
"""
from __future__ import annotations

import logging
import sys
import threading
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

import servicemanager          # noqa: E402
import win32service            # noqa: E402
import win32serviceutil        # noqa: E402

from agent.service.agent import Agent                      # noqa: E402
from agent.service.config import SERVICE_NAME, load_config  # noqa: E402
from agent.service.logsetup import setup_logging            # noqa: E402

log = logging.getLogger("ogk.service")


class OGKService(win32serviceutil.ServiceFramework):
    _svc_name_ = SERVICE_NAME
    _svc_display_name_ = "OpenGuard Kids Agent"
    _svc_description_ = ("Công cụ đồng hành của gia đình: đếm thời gian dùng máy, lọc website, áp luật của "
                         "phụ huynh. Luôn hiển thị biểu tượng cho trẻ biết (không chạy ẩn).")

    def __init__(self, args):
        super().__init__(args)
        self.stop_event = threading.Event()
        self.agent: Agent | None = None

    def GetAcceptedControls(self):
        return (super().GetAcceptedControls()
                | win32service.SERVICE_ACCEPT_SESSIONCHANGE
                | win32service.SERVICE_ACCEPT_POWEREVENT)

    def SvcOtherEx(self, control, event_type, data):
        if control == win32service.SERVICE_CONTROL_SESSIONCHANGE and self.agent is not None:
            session_id = data[0] if isinstance(data, tuple) else data
            self.agent.on_session_change(int(event_type), int(session_id))

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        if self.agent:
            self.agent.stop("service_stop")
        self.stop_event.set()

    def SvcDoRun(self):
        cfg = load_config()
        setup_logging(cfg)
        servicemanager.LogInfoMsg("OpenGuard Kids Agent đang khởi động")
        self.agent = Agent(cfg)
        reason = self.agent.run(self.stop_event)
        servicemanager.LogInfoMsg(f"OpenGuard Kids Agent đã dừng: {reason}")


def class_string() -> str:
    """Chuỗi lớp dạng đường-dẫn-tuyệt-đối (pythonservice tự thêm thư mục vào sys.path)."""
    return str(Path(__file__).with_suffix("")) + ".OGKService"


if __name__ == "__main__":
    win32serviceutil.HandleCommandLine(OGKService)
