"""Kết nối HTTPS tới OGK-Server: ghim chứng chỉ (F5), tự làm mới token, lưu bí mật bằng DPAPI.

Ghim chứng chỉ (certificate pinning): sau khi bắt tay TLS, tính SHA-256 của chứng chỉ server (dạng DER)
và so với giá trị trong cấu hình. Không khớp thì ĐÓNG kết nối TRƯỚC khi gửi bất kỳ byte nào của request
(token không bao giờ lọt ra ngoài). Nhờ vậy, kể cả khi trẻ cài một CA giả vào máy để chặn bắt HTTPS,
Agent vẫn không nói chuyện với server giả.

Token (DOCUMENT §4.1): access 15 phút + refresh 30 ngày xoay vòng. Gặp 401 thì refresh MỘT lần rồi
thử lại. Refresh token mới được LƯU NGAY (trước khi dùng) — nếu Agent tắt giữa chừng mà chưa lưu thì
token cũ đã bị server vô hiệu và máy phải ghép đôi lại.
"""
from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import logging
import socket
import ssl
import threading
import time
from dataclasses import asdict, dataclass
from urllib.parse import urlparse

from .config import AgentConfig
from .store import LocalStore

log = logging.getLogger("ogk.api")


class ApiError(Exception):
    def __init__(self, status: int, detail: str = "", retry_after: str | None = None):
        super().__init__(f"HTTP {status}: {detail}")
        self.status, self.detail, self.retry_after = status, detail, retry_after


class NetworkError(ApiError):
    """Không tới được server (mất mạng, server tắt, hết thời gian)."""
    def __init__(self, detail: str):
        super().__init__(0, detail)


class PinMismatch(NetworkError):
    """Chứng chỉ server không khớp giá trị đã ghim — coi như server giả."""


# Phải trùng server/core/constants.py: refresh trả 401 với detail này CHỈ khi thiết bị thật sự bị thu hồi.
DEVICE_REVOKED_DETAIL = "device_revoked"


class DeviceRevoked(ApiError):
    """Server xác nhận thu hồi (refresh -> detail `device_revoked`) / WebSocket 4403: thiết bị đã bị gỡ khỏi
    tài khoản phụ huynh. Các lỗi 401 khác KHÔNG phải thu hồi (xem ServerClient.refresh)."""


@dataclass
class Credentials:
    device_id: int
    access_token: str
    refresh_token: str
    device_secret: str
    access_expires_at: float = 0.0


def cert_fingerprint(der: bytes) -> str:
    return hashlib.sha256(der).hexdigest()


def make_tls_context(cfg: AgentConfig) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=cfg.ca_file) if cfg.ca_file else ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2          # F5: TLS 1.2+
    if cfg.server_cert_sha256:
        # Với CA tự ký của phòng lab, tên trong chứng chỉ thường không khớp IP -> danh tính server
        # được bảo đảm bằng mã ghim (mạnh hơn kiểm tên). Có ca_file thì vẫn kiểm chuỗi chứng chỉ.
        ctx.check_hostname = False
        if not cfg.ca_file:
            ctx.verify_mode = ssl.CERT_NONE
    return ctx


def verify_pin(sock: ssl.SSLSocket, expected: str | None) -> None:
    if not expected:
        return
    der = sock.getpeercert(binary_form=True) or b""
    if not hmac.compare_digest(cert_fingerprint(der), expected):
        sock.close()
        raise PinMismatch("Chứng chỉ server KHÔNG khớp mã ghim — từ chối kết nối")


def open_socket(cfg: AgentConfig, timeout: float | None = None) -> socket.socket:
    """Mở socket TCP (+TLS đã kiểm ghim) tới server. Dùng chung cho HTTP và WebSocket."""
    u = urlparse(cfg.server_url)
    secure = u.scheme in ("https", "wss")
    port = u.port or (443 if secure else 80)
    timeout = timeout or cfg.request_timeout_sec
    try:
        raw = socket.create_connection((u.hostname, port), timeout=timeout)
    except OSError as e:
        raise NetworkError(str(e)) from e
    if not secure:
        return raw
    try:
        tls = make_tls_context(cfg).wrap_socket(raw, server_hostname=u.hostname)
    except (OSError, ssl.SSLError) as e:
        raw.close()
        raise NetworkError(f"TLS lỗi: {e}") from e
    verify_pin(tls, cfg.server_cert_sha256)
    return tls


def check_transport(cfg: AgentConfig) -> None:
    u = urlparse(cfg.server_url)
    if u.scheme == "http" and not cfg.allow_insecure_http:
        raise ValueError("server_url phải là https:// (đặt allow_insecure_http=true chỉ khi phát triển)")
    if u.scheme == "https" and not cfg.server_cert_sha256:
        log.warning("CHƯA cấu hình server_cert_sha256: kết nối không được ghim chứng chỉ")


class ServerClient:
    def __init__(self, cfg: AgentConfig, store: LocalStore):
        check_transport(cfg)
        self.cfg, self.store = cfg, store
        self._lock = threading.RLock()
        self._refresh_lock = threading.Lock()
        raw = store.load_secrets()
        self.creds: Credentials | None = Credentials(**raw) if raw else None

    # ───────── trạng thái ─────────
    @property
    def enrolled(self) -> bool:
        return self.creds is not None

    @property
    def device_id(self) -> int | None:
        return self.creds.device_id if self.creds else None

    def _save(self) -> None:
        if self.creds:
            self.store.save_secrets(asdict(self.creds))

    def forget(self) -> None:
        """Thiết bị bị thu hồi / đã gỡ: xóa token và bí mật."""
        with self._lock:
            self.creds = None
            self.store.clear_secrets()

    # ───────── HTTP thấp ─────────
    def _raw(self, method: str, path: str, body: dict | None, token: str | None) -> tuple[int, dict, dict]:
        sock = open_socket(self.cfg)
        u = urlparse(self.cfg.server_url)
        conn = http.client.HTTPConnection(u.hostname, u.port, timeout=self.cfg.request_timeout_sec)
        conn.sock = sock              # dùng socket đã kiểm ghim (http.client không tự mở lại)
        headers = {"Accept": "application/json", "User-Agent": "OGK-Agent/1.0"}
        data = None
        if body is not None:
            data = json.dumps(body, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if token:
            headers["Authorization"] = f"Bearer {token}"
        try:
            conn.request(method, path, body=data, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
            payload = json.loads(raw) if raw else {}
            return resp.status, payload if isinstance(payload, dict) else {"data": payload}, dict(resp.getheaders())
        except (OSError, http.client.HTTPException, json.JSONDecodeError) as e:
            raise NetworkError(str(e)) from e
        finally:
            conn.close()

    def request(self, method: str, path: str, body: dict | None = None, *, auth: bool = True) -> dict:
        token = None
        if auth:
            if not self.creds:
                raise ApiError(401, "Chưa ghép đôi")
            if time.time() > self.creds.access_expires_at - 30:   # sắp hết hạn -> làm mới trước
                self.refresh()
            token = self.creds.access_token
        status, payload, headers = self._raw(method, path, body, token)
        # Chỉ refresh + gửi lại khi 401 là lỗi TOKEN (server kèm "WWW-Authenticate: Bearer"). 401 nghiệp vụ như
        # "mật khẩu phụ huynh không đúng" khi gỡ cài đặt KHÔNG được gửi lại: trước đây một lần nhập sai bị tính
        # hai lần vào bộ đếm khóa 5 lần (phát hiện khi nghiệm thu ca 21, 2026-11-22).
        token_problem = any(k.lower() == "www-authenticate" for k in headers)
        if status == 401 and auth and token_problem:
            self.refresh()
            status, payload, headers = self._raw(method, path, body, self.creds.access_token)
        if status >= 400:
            detail = payload.get("detail", "") if isinstance(payload, dict) else ""
            raise ApiError(status, str(detail), headers.get("retry-after") or headers.get("Retry-After"))
        return payload

    def refresh(self) -> None:
        with self._refresh_lock:
            if not self.creds:
                raise ApiError(401, "Chưa ghép đôi")
            status, payload, _ = self._raw("POST", "/auth/refresh", {"refresh_token": self.creds.refresh_token}, None)
            if status == 401:
                detail = str(payload.get("detail", "")) if isinstance(payload, dict) else ""
                if detail == DEVICE_REVOKED_DETAIL:
                    raise DeviceRevoked(401, "Server xác nhận thiết bị đã bị thu hồi")
                # 401 khác (refresh token cũ, lệch giờ, server cấu hình sai...): KHÔNG tự bỏ ghép đôi — vẫn áp luật
                # đệm và thử lại. Trước đây mọi 401 đều bị coi là thu hồi -> lùi đồng hồ làm Agent tự ngừng giám sát.
                raise ApiError(401, f"Refresh bị từ chối (tạm thời): {detail}")
            if status >= 400:
                raise ApiError(status, str(payload.get("detail", "")))
            with self._lock:
                self.creds.access_token = payload["access_token"]
                self.creds.refresh_token = payload["refresh_token"]
                self.creds.access_expires_at = time.time() + int(payload.get("expires_in", 900))
                self._save()          # LƯU NGAY: refresh token cũ đã chết ở phía server

    # ───────── API (DOCUMENT §4.1–4.2) ─────────
    def enroll(self, code: str, fingerprint: str) -> int:
        payload = self.request("POST", "/auth/enroll",
                               {"enrollment_code": code.strip().upper(), "device_fingerprint": fingerprint},
                               auth=False)
        with self._lock:
            self.creds = Credentials(device_id=int(payload["device_id"]), access_token=payload["access_token"],
                                     refresh_token=payload["refresh_token"], device_secret=payload["device_secret"],
                                     access_expires_at=time.time() + int(payload.get("expires_in", 900)))
            self._save()
        return self.creds.device_id

    def heartbeat(self, quota_used_sec: int, policy_version: int) -> dict:
        return self.request("POST", "/heartbeat", {"device_id": self.device_id,
                                                   "current_quota_used": max(0, min(int(quota_used_sec), 172800)),
                                                   "current_policy_version": policy_version})

    def get_policy(self) -> dict:
        return self.request("GET", f"/policy/{self.device_id}")

    def post_events(self, events: list[dict]) -> dict:
        return self.request("POST", "/events", {"events": events})

    def ack(self, command_ids: list[int]) -> dict:
        return self.request("POST", "/commands/ack", {"command_ids": command_ids[:100]})

    def child_view_token(self) -> dict:
        return self.request("POST", "/auth/child-view-token")

    def uninstall(self, parent_password: str) -> dict:
        return self.request("POST", "/devices/self/uninstall", {"parent_password": parent_password})


def fetch_fingerprint(url: str, timeout: float = 10) -> str:
    """Lấy SHA-256 chứng chỉ server để điền vào server_cert_sha256 (làm MỘT lần, trên mạng tin cậy)."""
    u = urlparse(url)
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    with socket.create_connection((u.hostname, u.port or 443), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=u.hostname) as tls:
            return cert_fingerprint(tls.getpeercert(binary_form=True))
