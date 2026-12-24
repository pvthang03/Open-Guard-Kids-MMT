"""Chụp cảnh cho video khi chạy với SERVICE thật: popup Tray (do service mở trong phiên người dùng) khi game.exe bị
kết thúc và khi trang bị chặn trong Chrome thật; trang lỗi của Chrome; Google SafeSearch."""
import ctypes
import ctypes.wintypes
import hashlib
import shutil
import subprocess
import sys
import time
from pathlib import Path

import psutil
import win32con
import win32gui
import win32process

from lib import OUT, ROOT, wait

sys.path.insert(0, str(ROOT / "agent" / "tools"))
from accept_a import put_policy  # noqa: E402
from tray_showcase import capture  # noqa: E402

ctypes.windll.shcore.SetProcessDpiAwareness(2)
SC = OUT / "scenes"
SC.mkdir(exist_ok=True)


def tray_pid():
    return next(p.pid for p in psutil.process_iter(["name", "cmdline"])
                if (p.info["name"] or "").lower() == "pythonw.exe" and (p.info["cmdline"] or [])[-2:] == ["-m", "agent.tray"])


def windows(pid):
    out = []

    def cb(h, _):
        if win32gui.IsWindowVisible(h) and win32process.GetWindowThreadProcessId(h)[1] == pid and win32gui.GetWindowText(h):
            out.append(h)
    win32gui.EnumWindows(cb, None)
    return out


def new_popup(pid, before, timeout=20):
    return wait(lambda: [h for h in windows(pid) if h not in before], timeout, 0.1)


def close(hs):
    for h in hs or []:
        win32gui.PostMessage(h, win32con.WM_CLOSE, 0, 0)


pid = tray_pid()
close(windows(pid))
time.sleep(1)

# ── 1. game.exe (bản sao đổi tên) bị kết thúc ──
d = Path(r"C:\Users\Public\ogk_test")
src = Path(r"C:\Program Files\Git\usr\bin\sleep.exe")
sha = hashlib.sha256(src.read_bytes()).hexdigest()
put_policy(apps={"mode": "blacklist", "blacklist": [{"name": "sleep.exe", "sha256": sha}]})
game = d / "game.exe"
shutil.copy2(src, game)
before = windows(pid)
t0 = time.perf_counter()
p = subprocess.Popen([str(game), "600"])
hs = new_popup(pid, before)
print("game.exe popup sau", round(time.perf_counter() - t0, 2), "s; game.exe exit", p.poll())
time.sleep(0.8)
for i, h in enumerate(hs or []):
    capture(h, SC / f"01_game_exe_bi_ket_thuc{i or ''}.png")
close(hs)
put_policy()
time.sleep(1)

# ── 2. Chrome thật mở trang bị chặn + Google SafeSearch ──
from playwright.sync_api import sync_playwright  # noqa: E402
exe = next(x for x in [chr(67) + r":/Program Files/Google/Chrome/Application/chrome.exe",
                       chr(67) + r":/Program Files (x86)/Microsoft/Edge/Application/msedge.exe"] if Path(x).exists())
with sync_playwright() as pw:
    b = pw.chromium.launch(executable_path=exe)
    page = b.new_page(viewport={"width": 1280, "height": 760}, locale="vi-VN")
    before = windows(pid)
    try:
        page.goto("http://www.facebook.com/", timeout=15000)
    except Exception as e:
        print("facebook:", str(e).splitlines()[0])
    page.screenshot(path=str(SC / "02_chrome_facebook_bi_chan.png"))
    hs = new_popup(pid, before)
    time.sleep(0.8)
    for i, h in enumerate(hs or []):
        capture(h, SC / f"03_popup_trang_bi_chan{i or ''}.png")
    close(hs)
    try:
        page.goto("https://www.google.com/search?q=hoc+toan+lop+3&hl=vi", timeout=20000)
        time.sleep(2)
        page.screenshot(path=str(SC / "04_google_safesearch.png"))
    except Exception as e:
        print("google:", str(e).splitlines()[0])
    b.close()
print("xong", sorted(x.name for x in SC.iterdir()))
