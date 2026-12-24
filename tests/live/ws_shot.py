"""Mở file pcapng bằng Wireshark GUI (bộ lọc hiển thị) và chụp đúng cửa sổ Wireshark."""
import ctypes
import subprocess
import sys
import time
from pathlib import Path

import win32con
import win32gui
import win32process

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "agent" / "tools"))
from tray_showcase import capture  # noqa: E402

ctypes.windll.shcore.SetProcessDpiAwareness(2)
pcap, flt, out = sys.argv[1], sys.argv[2], Path(sys.argv[3])
p = subprocess.Popen([r"C:\Program Files\Wireshark\Wireshark.exe", "-r", pcap, "-Y", flt])


def main_window():
    found = []

    def cb(h, _):
        if win32gui.IsWindowVisible(h) and win32process.GetWindowThreadProcessId(h)[1] == p.pid:
            t = win32gui.GetWindowText(h)
            if t:
                found.append((h, t))
    win32gui.EnumWindows(cb, None)
    return found


hwnd = None
for _ in range(120):
    ws = main_window()
    big = [h for h, t in ws if "Wireshark" in t and win32gui.GetWindowRect(h)[2] - win32gui.GetWindowRect(h)[0] > 600]
    if big:
        hwnd = big[0]
        break
    time.sleep(0.5)
print("windows:", main_window())
if hwnd:
    win32gui.ShowWindow(hwnd, win32con.SW_RESTORE)
    win32gui.MoveWindow(hwnd, 40, 40, 1500, 860, True)
    time.sleep(4)
    capture(hwnd, out)
    print("saved", out)
p.terminate()
