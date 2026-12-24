"""Kênh nội bộ giữa service (SYSTEM) và các tiến trình trong phiên của trẻ: Tray UI (Vinh), session probe,
lệnh CLI của quản trị viên. Đúng mục 4.2 của đề: **"HTTP 127.0.0.1 có token cục bộ"**.

  Địa chỉ + token: %ProgramData%\\OpenGuardKids\\public\\ipc.json  {"url","host","port","token"} (Users chỉ ĐỌC)
  Mỗi request gửi header:  Authorization: Bearer <token>   và   X-OGK-Role: tray | probe | cli

  GET  /v1/hello                       thông tin Agent (+ "announce" lần đầu Tray kết nối: NT1)
  GET  /v1/status                      thời gian còn lại, trạng thái khóa, policy...
  GET  /v1/notifications?after=N&wait=25   long-polling: thông báo mới (cảnh báo, lý do chặn...)
  POST /v1/child-token                 token child-view CHỈ ĐỌC để Tray gọi server
  POST /v1/child-request               ghi sự kiện unlock_request sau khi Tray đã gửi POST /requests
  POST /v1/enroll        {code}        ghép đôi
  POST /v1/uninstall     {parent_password}   gỡ cài đặt hợp pháp
  POST /v1/probe         {idle_sec, fg_pid}  CHỈ probe; phản hồi {"lock_screen": bool, "bye": bool}

Bảo mật:
  * Chỉ nghe 127.0.0.1 — máy khác trong mạng không kết nối được.
  * Bắt buộc token (đọc từ file mà Users chỉ đọc được); so sánh hằng thời gian.
  * Kiểm header Host phải là 127.0.0.1/localhost (chống DNS rebinding); KHÔNG trả header CORS, nên một
    trang web độc trong trình duyệt của trẻ không gọi được (header Authorization buộc preflight -> bị chặn).
  * Kênh này KHÔNG cấp thêm quyền: chỉ trạng thái, token child-view chỉ đọc, và những yêu cầu trẻ vốn được gửi.
    Riêng /v1/probe kiểm PID của tiến trình gửi phải đúng probe do service mở (chống tự báo "đang rảnh").
"""
from __future__ import annotations

import hmac
import http.client
import json
import logging
import secrets
import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

log = logging.getLogger("ogk.ipc")

ROLES = ("tray", "probe", "cli")
MAX_BODY = 16 * 1024
MAX_WAIT = 30.0
NOTIFY_KEEP = 200


def read_info(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def write_info(path: Path, host: str, port: int) -> str:
    """Ghi {"url","host","port","token"}. Giữ token cũ nếu có (Tray đang chạy không bị ngắt khi service khởi động lại)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    token = None
    try:
        token = read_info(path).get("token")
    except (OSError, ValueError):
        pass
    if not token or len(token) < 32:
        token = secrets.token_urlsafe(32)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps({"url": f"http://{host}:{port}", "host": host, "port": port, "token": token}),
                   encoding="utf-8")
    tmp.replace(path)
    return token


def peer_pid(local_port: int, server_port: int) -> int | None:
    """PID của tiến trình sở hữu đầu kia của kết nối loopback (psutil, cần quyền SYSTEM trên Windows)."""
    try:
        import psutil
        for c in psutil.net_connections(kind="tcp"):
            if c.laddr and c.raddr and c.laddr.port == local_port and c.raddr.port == server_port:
                return c.pid
    except Exception:
        log.debug("Không tra được PID của client IPC", exc_info=True)
    return None


@dataclass
class Caller:
    role: str
    pid: int | None = None


class IpcServer:
    """Máy chủ HTTP nội bộ. `handler(caller, method, path, query, body) -> (status, dict)`."""

    def __init__(self, host: str, port: int, token: str,
                 handler: Callable[[Caller, str, str, dict, dict], tuple[int, dict]],
                 verify_probe: Callable[[int | None], bool] | None = None):
        self.host, self.port, self.token = host, port, token
        self.handler, self.verify_probe = handler, verify_probe
        self._last_seen: dict[str, float] = {}
        self._notes: deque[dict] = deque(maxlen=NOTIFY_KEEP)
        self._seq = 0
        self._cond = threading.Condition()
        self._httpd: ThreadingHTTPServer | None = None
        self.boot_id = secrets.token_hex(4)          # đổi mỗi lần service chạy -> Tray biết phải đọc lại từ đầu

    # ───────── vòng đời ─────────
    def start(self) -> None:
        server = self

        class Handler(_Handler):
            ipc = server

        self._httpd = ThreadingHTTPServer((self.host, self.port), Handler)
        self._httpd.daemon_threads = True
        self.port = self._httpd.server_address[1]
        threading.Thread(target=self._httpd.serve_forever, kwargs={"poll_interval": 0.5},
                         daemon=True, name="ipc").start()
        log.info("IPC HTTP lắng nghe http://%s:%s", self.host, self.port)

    def stop(self) -> None:
        with self._cond:
            self._cond.notify_all()
        if self._httpd:
            self._httpd.shutdown()
            self._httpd.server_close()

    # ───────── ai đang kết nối ─────────
    def seen(self, role: str) -> None:
        self._last_seen[role] = time.monotonic()

    def alive(self, role: str, within: float) -> bool:
        t = self._last_seen.get(role)
        return t is not None and time.monotonic() - t <= within

    # ───────── thông báo cho Tray (long-polling) ─────────
    def notify(self, msg: dict) -> int:
        with self._cond:
            self._seq += 1
            self._notes.append({"seq": self._seq, **msg})
            self._cond.notify_all()
            return self._seq

    def notifications(self, after: int, wait: float) -> dict:
        deadline = time.monotonic() + min(max(wait, 0.0), MAX_WAIT)
        with self._cond:
            if after > self._seq:            # client giữ số thứ tự của lần chạy trước
                after = 0
            while self._seq <= after and time.monotonic() < deadline:
                self._cond.wait(deadline - time.monotonic())
            items = [n for n in self._notes if n["seq"] > after]
            return {"boot_id": self.boot_id, "last": self._seq, "items": items}


class _Handler(BaseHTTPRequestHandler):
    ipc: IpcServer
    server_version = "OGK-Agent-IPC"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):          # không ghi request (có thể chứa mật khẩu phụ huynh) ra log
        return

    def _send(self, status: int, payload: dict) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _auth(self) -> Caller | None:
        host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]").lower()
        if host not in ("127.0.0.1", "localhost"):
            self._send(403, {"error": "bad_host"})
            return None
        auth = self.headers.get("Authorization", "")
        token = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
        role = self.headers.get("X-OGK-Role", "")
        if role not in ROLES or not hmac.compare_digest(token, self.ipc.token):
            self._send(401, {"error": "unauthorized"})
            return None
        caller = Caller(role)
        if role == "probe" and self.ipc.verify_probe is not None:
            caller.pid = peer_pid(self.client_address[1], self.ipc.port)
            if not self.ipc.verify_probe(caller.pid):
                self._send(403, {"error": "unknown_probe"})
                return None
        self.ipc.seen(role)
        return caller

    def _handle(self, method: str) -> None:
        caller = self._auth()
        if caller is None:
            return
        u = urlparse(self.path)
        query = {k: v[-1] for k, v in parse_qs(u.query).items()}
        body: dict = {}
        if method == "POST":
            n = int(self.headers.get("Content-Length") or 0)
            if n > MAX_BODY:
                self._send(413, {"error": "too_large"})
                return
            try:
                body = json.loads(self.rfile.read(n) or b"{}")
            except ValueError:
                self._send(400, {"error": "bad_json"})
                return
            if not isinstance(body, dict):
                self._send(400, {"error": "bad_json"})
                return
        if method == "GET" and u.path == "/v1/notifications":
            try:
                after, wait = int(query.get("after", 0)), float(query.get("wait", 0))
            except ValueError:
                self._send(400, {"error": "bad_query"})
                return
            self._send(200, self.ipc.notifications(after, wait))
            return
        try:
            status, payload = self.ipc.handler(caller, method, u.path, query, body)
        except Exception:
            log.exception("Lỗi xử lý IPC %s %s", method, u.path)
            status, payload = 500, {"error": "internal"}
        self._send(status, payload)

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")


class IpcClient:
    """Client mẫu (CLI và probe dùng; Tray UI của Vinh dùng lại được nguyên lớp này)."""

    def __init__(self, role: str = "tray", host: str = "127.0.0.1", port: int = 47653,
                 token: str = "", timeout: float = 15):
        self.role, self.host, self.port, self.token, self.timeout = role, host, port, token, timeout

    @classmethod
    def from_info(cls, role: str, path: Path | None = None, timeout: float = 15) -> "IpcClient":
        """Cách Tray UI nên dùng: c = IpcClient.from_info("tray"); c.get("/v1/status")."""
        from .config import ipc_info_path
        info = read_info(path or ipc_info_path())
        return cls(role, info["host"], int(info["port"]), info["token"], timeout)

    def call(self, method: str, path: str, body: dict | None = None, timeout: float | None = None) -> tuple[int, dict]:
        conn = http.client.HTTPConnection(self.host, self.port, timeout=timeout or self.timeout)
        try:
            data = json.dumps(body).encode("utf-8") if body is not None else None
            conn.request(method, path, body=data, headers={
                "Authorization": f"Bearer {self.token}", "X-OGK-Role": self.role,
                "Content-Type": "application/json"})
            r = conn.getresponse()
            raw = r.read()
            return r.status, (json.loads(raw) if raw else {})
        finally:
            conn.close()

    def _ok(self, status: int, payload: dict) -> dict:
        if status in (401, 403):
            raise PermissionError(payload.get("error", "IPC từ chối"))
        return payload

    def get(self, path: str, timeout: float | None = None) -> dict:
        return self._ok(*self.call("GET", path, timeout=timeout))

    def post(self, path: str, body: dict | None = None, timeout: float | None = None) -> dict:
        return self._ok(*self.call("POST", path, body or {}, timeout=timeout))

    def hello(self) -> dict:
        return self.get("/v1/hello")

    def wait_notifications(self, after: int = 0, wait: float = 25) -> dict:
        """Long-polling: trả ngay khi có thông báo mới, hoặc sau `wait` giây nếu không có gì."""
        return self.get(f"/v1/notifications?after={after}&wait={wait}", timeout=wait + 10)
