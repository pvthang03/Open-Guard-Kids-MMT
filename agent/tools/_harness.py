"""Hạ tầng dùng chung cho các công cụ đo trên một máy (bench_local.py — M4, fault_tests.py — M5).

Dựng OGK-Server thật (uvicorn, tiến trình con, DB SQLite riêng) và OGK-Agent thật (agent_sandbox.py, tiến trình con),
gọi API như dashboard, đọc trạng thái Agent qua IPC như CLI `python -m agent.service status`.
"""
from __future__ import annotations

import base64
import json
import os
import secrets
import socket
import sqlite3
import statistics
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOLS = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(TOOLS))

PASSWORD = "Mat-khau-do-dac-2026"


def utf8_console() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            pass


def free_port(kind=socket.SOCK_STREAM) -> int:
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def percentile(values: list[float], p: float) -> float:
    s = sorted(values)
    k = (len(s) - 1) * p / 100
    lo, hi = int(k), min(int(k) + 1, len(s) - 1)
    return s[lo] + (s[hi] - s[lo]) * (k - lo)


def stats(values: list[float]) -> dict:
    if not values:
        return {"n": 0, "p50": float("nan"), "p95": float("nan"), "mean": float("nan"), "max": float("nan")}
    return {"n": len(values), "p50": percentile(values, 50), "p95": percentile(values, 95),
            "mean": statistics.mean(values), "max": max(values)}


def wait(cond, timeout: float = 10.0, step: float = 0.01) -> bool:
    end = time.perf_counter() + timeout
    while time.perf_counter() < end:
        try:
            if cond():
                return True
        except Exception:
            pass
        time.sleep(step)
    return False


def call(base: str, method: str, path: str, body: dict | None = None, token: str | None = None, timeout=15):
    req = urllib.request.Request(base + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json",
                                          **({"Authorization": f"Bearer {token}"} if token else {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        raw = r.read()
        return json.loads(raw) if raw else None


def real_pid(proc: subprocess.Popen) -> int:
    """PID của trình thông dịch thật. Trên Windows, python.exe của venv chỉ là trình khởi chạy: nó sinh ra tiến trình
    Python thật làm CON. Đo CPU/RAM hay kết thúc tiến trình phải nhắm vào tiến trình con này."""
    import psutil
    try:
        kids = psutil.Process(proc.pid).children(recursive=True)
    except psutil.Error:
        return proc.pid
    py = [k for k in kids if k.name().lower().startswith("python")]
    return py[-1].pid if py else proc.pid


def kill_tree(proc: subprocess.Popen | None) -> None:
    """TerminateProcess cả cây tiến trình (trình khởi chạy + trình thông dịch thật) — như End task / taskkill /f."""
    import psutil
    if not proc or proc.poll() is not None:
        return
    try:
        kids = psutil.Process(proc.pid).children(recursive=True)
    except psutil.Error:
        kids = []
    for k in kids:
        try:
            k.kill()
        except psutil.Error:
            pass
    proc.kill()
    proc.wait(10)
    psutil.wait_procs(kids, timeout=10)


def detect_upstream() -> str | None:
    """DNS gốc IPv4 của card mạng đang dùng (không đổi gì trên máy)."""
    try:
        from agent.service import netguard
        for u in netguard.original_upstreams(netguard.read_adapter_dns()):
            host = u.rsplit(":", 1)[0] if u.count(":") == 1 else u
            if "." in host and not host.startswith("127."):
                return host
    except Exception:
        pass
    # Dự phòng: đọc từ `ipconfig /all` (PowerShell Get-NetAdapter có thể rất chậm trên một số máy)
    import re
    try:
        out = subprocess.run(["ipconfig", "/all"], capture_output=True, text=True, timeout=20,
                             encoding="utf-8", errors="replace").stdout
    except Exception:
        return None
    for m in re.finditer(r"DNS Servers[ .]*:\s*([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)", out):
        if not m.group(1).startswith("127."):
            return m.group(1)
    return None


class Server:
    """OGK-Server thật trong tiến trình con; giữ nguyên DB + khóa khi khởi động lại (kịch bản M5-K2)."""

    def __init__(self, directory: Path, port: int | None = None, clock_offset_sec: float = 0):
        """clock_offset_sec ≠ 0: đồng hồ của server lệch đi bấy nhiêu giây (đo M6 mà không phải đổi giờ máy)."""
        self.clock_offset_sec = clock_offset_sec
        self.dir = Path(directory)
        self.port = port or free_port()
        self.base = f"http://127.0.0.1:{self.port}"
        self.db = self.dir / "server.db"
        self.env = {**os.environ, "OGK_ENV": "dev", "OGK_DATABASE_URL": f"sqlite:///{self.db.as_posix()}",
                    "OGK_JWT_SECRET": secrets.token_urlsafe(48), "OGK_POLICY_HMAC_KEY": secrets.token_urlsafe(48),
                    "OGK_AES_KEY": base64.urlsafe_b64encode(secrets.token_bytes(32)).decode(),
                    "OGK_ARGON2_MEMORY_KIB": "8192", "OGK_DISABLE_RETENTION": "1", "OGK_RATE_LIMIT_LOGIN": "1000",
                    "PYTHONUTF8": "1"}
        self.proc: subprocess.Popen | None = None

    def start(self, timeout: float = 60) -> float:
        """Khởi động, trả về số giây tới khi /health trả 200."""
        t0 = time.perf_counter()
        log = open(self.dir / "server.log", "a", encoding="utf-8")
        cmd = f"import uvicorn; uvicorn.run('main:app', host='127.0.0.1', port={self.port}, log_level='warning')"
        if self.clock_offset_sec:
            # Thay core.clock.utcnow TRƯỚC khi nạp main: mọi router nhận hàm đã lệch (server_time, created_at…)
            cmd = ("import datetime, core.clock as c; _u = c.utcnow; "
                   f"c.utcnow = lambda: _u() + datetime.timedelta(seconds={self.clock_offset_sec}); " + cmd)
        self.proc = subprocess.Popen([sys.executable, "-B", "-c", cmd], cwd=ROOT / "server", env=self.env,
                                     stdout=log, stderr=log)
        if not wait(lambda: urllib.request.urlopen(self.base + "/health", timeout=1).status == 200, timeout, 0.05):
            kill_tree(self.proc)             # không để lại tiến trình mồ côi khi khởi động thất bại
            raise RuntimeError("Server không khởi động được, xem " + str(self.dir / "server.log"))
        return time.perf_counter() - t0

    def seed(self) -> None:
        """Nạp dữ liệu mẫu (server/seed.py: tài khoản demo, 2 con, 7 ngày sự kiện) vào DB của server này."""
        subprocess.run([sys.executable, "-B", "-c", "from seed import seed; seed()"], cwd=ROOT / "server",
                       env=self.env, check=True, capture_output=True)

    def kill(self) -> None:
        """TerminateProcess — giống server sập / bị tắt đột ngột (không tắt êm)."""
        kill_tree(self.proc)

    def query(self, sql: str, args=()) -> list:
        con = sqlite3.connect(self.db, timeout=10)
        try:
            return con.execute(sql, args).fetchall()
        finally:
            con.close()


def make_family(base: str, blacklist: list[str]) -> dict:
    email = f"do-dac-{time.time_ns()}@example.com"
    call(base, "POST", "/auth/parent/register", {"email": email, "password": PASSWORD})
    token = call(base, "POST", "/auth/parent/login", {"email": email, "password": PASSWORD})["access_token"]
    child = call(base, "POST", "/children", {"name": "Bé đo"}, token)["id"]
    # lịch cả tuần, quota lớn: phép đo không bị khóa máy giữa chừng
    config = {"daily_quota": {"weekday_minutes": 1440, "weekend_minutes": 1440},
              "weekly_schedule": [[1] * 48 for _ in range(7)],
              "domains": {"blacklist": blacklist, "blocked_categories": ["age_inappropriate", "social_network"]}}
    call(base, "PUT", "/policies", {"child_id": child, "config": config}, token)
    code = call(base, "POST", "/devices/enrollment-codes", {"child_id": child}, token)["enrollment_code"]
    return {"token": token, "child": child, "code": code, "config": config}


class AgentProc:
    """OGK-Agent thật (agent_sandbox.py) trong tiến trình con."""

    def __init__(self, directory: Path, server_url: str, upstream: str, heartbeat: int = 60):
        self.data = Path(directory) / "agent"
        self.data.mkdir(parents=True, exist_ok=True)
        self.dns_port = free_port(socket.SOCK_DGRAM)
        self.server_url, self.upstream, self.heartbeat = server_url, upstream, heartbeat
        self.log = Path(directory) / "agent.log"
        self.proc: subprocess.Popen | None = None

    def start(self, timeout: float = 60) -> float:
        """Khởi động, trả về số giây tới khi DNS proxy trả lời được (Agent sẵn sàng)."""
        from measure_dns import query
        info = self.data / "public" / "ipc.json"
        if info.exists():
            info.unlink()
        t0 = time.perf_counter()
        self.proc = subprocess.Popen([sys.executable, "-B", str(TOOLS / "agent_sandbox.py"), "--data", str(self.data),
                                      "--server", self.server_url, "--dns-port", str(self.dns_port),
                                      "--upstream", f"{self.upstream}:53", "--heartbeat", str(self.heartbeat),
                                      "--log-file", str(self.log)],
                                     env={**os.environ, "PYTHONUTF8": "1"},
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        def ready():
            return info.exists() and query("127.0.0.1", "ready-check.restricted-sim-01.example",
                                           self.dns_port, timeout=0.5)[1] is not None
        if not wait(ready, timeout, 0.05):
            kill_tree(self.proc)
            raise RuntimeError("Agent không khởi động được, xem " + str(self.log))
        return time.perf_counter() - t0

    def ipc(self):
        from agent.service.ipc import IpcClient
        return IpcClient.from_info("cli", self.data / "public" / "ipc.json", timeout=20)

    def status(self) -> dict:
        return self.ipc().get("/v1/status")

    def enroll(self, code: str) -> None:
        assert self.ipc().post("/v1/enroll", {"code": code})["enrolled"]

    def kill(self) -> None:
        """TerminateProcess — đúng như `taskkill /f` hoặc End task trong Task Manager."""
        kill_tree(self.proc)

    @property
    def pid(self) -> int:
        """PID của tiến trình Python thật đang chạy Agent (không phải trình khởi chạy của venv)."""
        return real_pid(self.proc)


def machine_info() -> list[tuple[str, str]]:
    import platform
    import psutil
    try:
        cpu = subprocess.run(["powershell", "-NoProfile", "-Command", "(Get-CimInstance Win32_Processor).Name"],
                             capture_output=True, text=True, timeout=20).stdout.strip()
    except Exception:
        cpu = platform.processor()
    try:
        commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, capture_output=True,
                                text=True).stdout.strip()
    except OSError:
        commit = ""
    commit = f"`{commit}`" if commit else "bản nộp (không có thông tin git)"
    return [("Hệ điều hành", platform.platform()), ("CPU", f"{cpu} · {psutil.cpu_count()} luồng"),
            ("RAM", f"{psutil.virtual_memory().total / 2 ** 30:.1f} GB"), ("Python", platform.python_version()),
            ("Phiên bản mã", commit)]
