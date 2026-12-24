"""Quản lý các kết nối WebSocket đang mở (mỗi thiết bị tối đa một kết nối).

Lưu trong RAM của tiến trình -> chạy `uvicorn` MỘT worker. Nếu nhiều worker, lệnh tạo ở worker A
không thấy socket ở worker B; khi đó lệnh vẫn đến Agent qua heartbeat (<= 60s) nhờ hàng đợi Command
trong DB (muốn <5s với nhiều worker cần Redis pub/sub)."""
import asyncio
import logging

from fastapi import WebSocket

log = logging.getLogger("ogk.ws")
SEND_TIMEOUT_SEC = 3


class ConnectionManager:
    def __init__(self) -> None:
        self._conns: dict[int, WebSocket] = {}

    async def connect(self, device_id: int, ws: WebSocket) -> None:
        old = self._conns.get(device_id)
        self._conns[device_id] = ws
        if old is not None and old is not ws:       # agent kết nối lại -> đóng socket cũ (nửa mở)
            try:
                await old.close(code=4000, reason="replaced_by_new_connection")
            except Exception:
                pass

    def disconnect(self, device_id: int, ws: WebSocket) -> None:
        if self._conns.get(device_id) is ws:
            del self._conns[device_id]

    def is_online(self, device_id: int) -> bool:
        return device_id in self._conns

    async def send(self, device_id: int, message: dict) -> bool:
        """Đẩy tin tới thiết bị. Trả False nếu offline hoặc gửi lỗi (lệnh vẫn nằm trong hàng đợi DB)."""
        ws = self._conns.get(device_id)
        if ws is None:
            return False
        try:
            await asyncio.wait_for(ws.send_json(message), timeout=SEND_TIMEOUT_SEC)
            return True
        except Exception as e:
            log.info("WS send thất bại device=%s: %s", device_id, e)
            self.disconnect(device_id, ws)
            return False

    async def kick(self, device_id: int, code: int = 4403, reason: str = "revoked") -> None:
        ws = self._conns.pop(device_id, None)
        if ws is not None:
            try:
                await ws.close(code=code, reason=reason)
            except Exception:
                pass


manager = ConnectionManager()
