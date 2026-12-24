"""Tiện ích nghiệm thu với service THẬT (OGKAgent cài trên máy, server TLS 127.0.0.1:8443)."""
from __future__ import annotations

import ctypes
import os
import tempfile
import json
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path

# Trạng thái chạy (DB server, chứng chỉ, khóa, family.json) — KHÔNG nằm trong dự án
HERE = Path(os.environ.get("OGK_LIVE_STATE") or Path(tempfile.gettempdir()) / "ogk-live")
HERE.mkdir(parents=True, exist_ok=True)
ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "tests" / "results" / "live"
OUT.mkdir(parents=True, exist_ok=True)
BASE = "https://127.0.0.1:8443"
PROGRAMDATA = Path(r"C:\ProgramData\OpenGuardKids")
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))
for s in (sys.stdout, sys.stderr):
    try:
        s.reconfigure(encoding="utf-8")
    except Exception:
        pass

_CTX = ssl.create_default_context()
_CTX.check_hostname = False
_CTX.verify_mode = ssl.CERT_NONE


def fam() -> dict:
    return json.loads((HERE / "family.json").read_text(encoding="utf-8"))


def save_fam(d: dict) -> None:
    (HERE / "family.json").write_text(json.dumps(d, indent=2, ensure_ascii=False), encoding="utf-8")


def api(method: str, path: str, body=None, token: str | None = None, timeout=15):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_CTX) as r:
            raw = r.read()
            return json.loads(raw) if raw else None
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"{method} {path} -> {e.code} {e.read()[:300]!r}") from None


def ipc(method: str, path: str, body=None, timeout=15):
    """Gọi IPC của service như CLI `python -m agent.service status` (token cục bộ trong public/ipc.json)."""
    from agent.service.ipc import IpcClient
    c = IpcClient.from_info("cli", PROGRAMDATA / "public" / "ipc.json", timeout=timeout)
    return c.call(method, path, body)[1]


def status() -> dict:
    return ipc("GET", "/v1/status")


def now() -> str:
    return datetime.now().strftime("%H:%M:%S.%f")[:-3]


class Log:
    def __init__(self, name: str):
        self.path = OUT / f"{name}.log"
        self.f = open(self.path, "a", encoding="utf-8")

    def __call__(self, *a):
        line = f"[{now()}] " + " ".join(str(x) for x in a)
        print(line, flush=True)
        self.f.write(line + "\n")
        self.f.flush()


# ── phiên Windows ──
WTS = ctypes.windll.wtsapi32
K32 = ctypes.windll.kernel32


def my_session() -> int:
    sid = ctypes.c_ulong()
    K32.ProcessIdToSessionId(K32.GetCurrentProcessId(), ctypes.byref(sid))
    return sid.value


def session_state(sid: int | None = None) -> int:
    """0 = WTSActive, 4 = WTSDisconnected (bị Agent khóa), ..."""
    sid = my_session() if sid is None else sid
    buf, n = ctypes.c_void_p(), ctypes.c_ulong()
    if not WTS.WTSQuerySessionInformationW(None, sid, 8, ctypes.byref(buf), ctypes.byref(n)):   # WTSConnectState
        return -1
    v = ctypes.cast(buf, ctypes.POINTER(ctypes.c_int)).contents.value
    WTS.WTSFreeMemory(buf)
    return v


def console_session() -> int:
    return K32.WTSGetActiveConsoleSessionId()


def session_active() -> bool:
    return session_state() == 0 and console_session() == my_session()


def wait(cond, timeout: float, step: float = 0.05):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            v = cond()
            if v:
                return v
        except Exception:
            pass
        time.sleep(step)
    return None


def shot(name: str) -> Path | None:
    """Chụp toàn màn hình của phiên hiện tại (chỉ được khi phiên đang Active)."""
    try:
        from PIL import ImageGrab
        p = OUT / f"{name}.png"
        ImageGrab.grab(all_screens=True).save(p)
        return p
    except Exception as e:
        print("shot lỗi:", e)
        return None


def run(cmd, timeout=60, **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, encoding="utf-8", errors="replace",
                          **kw)


def nslookup(name: str, server: str | None = None, timeout=8) -> str:
    args = ["nslookup", "-timeout=2", "-retry=1", name] + ([server] if server else [])
    try:
        r = run(args, timeout=timeout)
        lines = [x for x in (r.stdout + "\n" + r.stderr).splitlines()
                 if x.strip() and not x.startswith(("Server:", "Address:  ::1", "Non-authoritative"))]
        return " | ".join(x.strip() for x in lines)
    except subprocess.TimeoutExpired:
        return "TIMEOUT"
