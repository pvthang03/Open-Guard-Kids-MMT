"""Kênh WebSocket nhận lệnh khẩn (khóa ngay / mở khóa / +15 phút) — mục tiêu < 5 giây (F4).

Giao thức: DOCUMENT §5.3. Điểm chính:
  * Xác thực bằng header Authorization (không để token trên URL — tránh lọt vào log proxy).
  * Socket được mở bằng api.open_socket -> CÙNG cơ chế ghim chứng chỉ với HTTPS.
  * Mất kết nối -> nối lại theo backoff mũ 1, 2, 4 … 60 s (không dồn dập server khi nó đang sập).
  * Mã đóng 4401 (token hết hạn) -> refresh rồi nối lại; 4403 (thiết bị bị gỡ) -> dừng hẳn.
  * Lệnh có thể đến hai lần (WS + heartbeat) -> Agent khử trùng theo command.id (agent.py).
"""
from __future__ import annotations

import json
import logging
import struct
import threading
import time
from collections.abc import Callable
from urllib.parse import urlparse

import websocket   # websocket-client

from .api import ApiError, DeviceRevoked, ServerClient, open_socket

log = logging.getLogger("ogk.ws")

CLOSE_UNAUTHORIZED, CLOSE_REVOKED, CLOSE_REPLACED = 4401, 4403, 4000
RECV_TIMEOUT = 90          # server ping mỗi 30 s; 90 s im lặng = kết nối "nửa mở" -> nối lại
MAX_BACKOFF = 60


class WsClient:
    def __init__(self, client: ServerClient, on_message: Callable[[dict], None],
                 on_revoked: Callable[[], None], on_connected: Callable[[], None] | None = None):
        self.client = client
        self.on_message, self.on_revoked = on_message, on_revoked
        self.on_connected = on_connected
        self._stop = threading.Event()
        self._ws: websocket.WebSocket | None = None
        self._send_lock = threading.Lock()
        self.connected = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, daemon=True, name="ws")
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        ws = self._ws
        if ws:
            try:
                ws.close()
            except Exception:
                pass

    def send(self, msg: dict) -> bool:
        ws = self._ws
        if ws is None or not self.connected.is_set():
            return False
        try:
            with self._send_lock:
                ws.send(json.dumps(msg))
            return True
        except Exception:
            return False

    def ack(self, command_ids: list[int]) -> bool:
        return self.send({"type": "ack", "command_ids": command_ids})

    # ───────── vòng lặp ─────────
    def _url(self) -> str:
        u = urlparse(self.client.cfg.server_url)
        scheme = "wss" if u.scheme == "https" else "ws"
        return f"{scheme}://{u.netloc}/ws/device/{self.client.device_id}"

    def _run(self) -> None:
        backoff = 1
        while not self._stop.is_set():
            if not self.client.enrolled:
                self._stop.wait(5)
                continue
            code = None
            try:
                code = self._session()
                backoff = 1                       # đã kết nối được -> lần sau nối lại ngay
            except DeviceRevoked:
                self.on_revoked()
                return
            except websocket.WebSocketBadStatusException as e:
                # Server từ chối bắt tay (token hết hạn / sai) -> làm mới token rồi thử lại
                log.info("WS bị từ chối bắt tay (%s) — làm mới token", e.status_code)
                code = CLOSE_UNAUTHORIZED
            except (ApiError, OSError, websocket.WebSocketException) as e:
                log.debug("WS lỗi: %s", e)
            finally:
                self.connected.clear()
                self._ws = None

            if code == CLOSE_REVOKED:
                log.warning("Server báo thiết bị đã bị gỡ (4403)")
                self.on_revoked()
                return
            if code == CLOSE_UNAUTHORIZED:
                try:
                    self.client.refresh()
                    continue                       # nối lại ngay bằng token mới
                except DeviceRevoked:
                    self.on_revoked()
                    return
                except ApiError:
                    pass
            if self._stop.wait(backoff):
                return
            backoff = min(backoff * 2, MAX_BACKOFF)

    def _session(self) -> int | None:
        """Một phiên kết nối. Trả mã đóng của server (nếu có)."""
        if self.client.creds.access_expires_at - 30 < time.time():
            self.client.refresh()
        sock = open_socket(self.client.cfg, timeout=10)
        ws = websocket.WebSocket()
        ws.connect(self._url(), socket=sock, timeout=10,
                   header=[f"Authorization: Bearer {self.client.creds.access_token}"])
        ws.settimeout(RECV_TIMEOUT)
        self._ws = ws
        self.connected.set()
        log.info("WebSocket đã kết nối")
        if self.on_connected:
            # Vừa có mạng / server trở lại: đồng bộ NGAY (gửi sự kiện đệm, heartbeat, tải policy) thay vì chờ nhịp
            # heartbeat kế tiếp. Đo M5 trước khi sửa: sự kiện đệm phải chờ tới 58–70 s sau khi WS đã nối lại.
            try:
                self.on_connected()
            except Exception:
                log.exception("on_connected lỗi")
        try:
            while not self._stop.is_set():
                try:
                    opcode, data = ws.recv_data(control_frame=True)
                except websocket.WebSocketTimeoutException:
                    log.info("WS im lặng quá %s s — nối lại", RECV_TIMEOUT)
                    return None
                if opcode == websocket.ABNF.OPCODE_CLOSE:
                    return struct.unpack("!H", data[:2])[0] if len(data) >= 2 else None
                if opcode != websocket.ABNF.OPCODE_TEXT:
                    continue
                if len(data) > 8192:
                    continue
                try:
                    msg = json.loads(data)
                except ValueError:
                    continue
                if isinstance(msg, dict):
                    self.on_message(msg)
        finally:
            try:
                ws.close()
            except Exception:
                pass
        return None
