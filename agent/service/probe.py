"""Session probe — tiến trình rất nhỏ chạy TRONG phiên của trẻ (quyền user), do service mở.

Vì sao cần: service chạy ở phiên 0 (cô lập), Windows KHÔNG cho nó biết bàn phím/chuột của phiên 1 có
được chạm vào không, cũng không biết cửa sổ nào đang ở tiền cảnh — mà đề F1 bắt buộc "không tính khi
không có thao tác quá 5 phút". Probe hỏi giúp rồi báo về qua IPC HTTP 127.0.0.1 (mỗi 2 giây):

  POST /v1/probe {"idle_sec": 12.3, "fg_pid": 4321}  ->  {"lock_screen": false, "bye": false}

Chỉ đúng HAI con số. KHÔNG đọc tiêu đề cửa sổ, KHÔNG đọc phím gõ, KHÔNG chụp màn hình (NT2).
Phản hồi có "lock_screen": true khi cần khóa -> probe gọi LockWorkStation() (khóa đúng như phím Win+L,
ứng dụng của trẻ vẫn mở nguyên, các chức năng khẩn cấp của Windows trên màn hình khóa không bị ảnh hưởng).

Chạy: pythonw -m agent.service.probe
"""
from __future__ import annotations

import logging
import sys
import time

from .ipc import IpcClient

log = logging.getLogger("ogk.probe")
REPORT_EVERY = 2.0
GIVE_UP_AFTER = 300        # service không còn chạy quá 5 phút -> probe tự thoát, không chạy mồ côi


if sys.platform == "win32":   # pragma: no cover
    import ctypes
    from ctypes import wintypes

    class _LASTINPUTINFO(ctypes.Structure):
        _fields_ = [("cbSize", wintypes.UINT), ("dwTime", wintypes.DWORD)]

    _user32 = ctypes.windll.user32
    _kernel32 = ctypes.windll.kernel32

    def idle_seconds() -> float:
        lii = _LASTINPUTINFO(cbSize=ctypes.sizeof(_LASTINPUTINFO))
        if not _user32.GetLastInputInfo(ctypes.byref(lii)):
            return 0.0
        return ((_kernel32.GetTickCount() - lii.dwTime) & 0xFFFFFFFF) / 1000.0

    def foreground_pid() -> int | None:
        hwnd = _user32.GetForegroundWindow()
        if not hwnd:
            return None
        pid = wintypes.DWORD()
        _user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        return pid.value or None

    def lock_workstation() -> bool:
        return bool(_user32.LockWorkStation())
else:
    def idle_seconds() -> float:
        return 0.0

    def foreground_pid() -> int | None:
        return None

    def lock_workstation() -> bool:
        log.info("lock_screen (giả lập ngoài Windows)")
        return False


def run() -> None:
    failing_since: float | None = None
    client: IpcClient | None = None
    while True:
        try:
            client = client or IpcClient.from_info("probe", timeout=5)   # đọc public\\ipc.json (Users chỉ đọc)
            reply = client.post("/v1/probe", {"idle_sec": round(idle_seconds(), 1), "fg_pid": foreground_pid()})
            failing_since = None
        except (OSError, ValueError, PermissionError):
            client = None                                  # service khởi động lại -> đọc lại cổng/token
            failing_since = failing_since or time.monotonic()
            if time.monotonic() - failing_since > GIVE_UP_AFTER:
                return
            time.sleep(5)
            continue
        if reply.get("lock_screen"):
            lock_workstation()
        if reply.get("bye"):                               # service dừng hẳn / tự dừng -> probe thoát theo
            return
        time.sleep(REPORT_EVERY)


if __name__ == "__main__":
    run()
