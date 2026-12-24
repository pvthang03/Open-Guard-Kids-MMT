"""Kênh WebSocket hai chiều Server <-> Agent để đẩy lệnh khẩn (độ trễ mục tiêu < 5 giây).

URL:  ws(s)://host/ws/device/{device_id}?token=<access_token>
      (hoặc header `Authorization: Bearer <token>` nếu thư viện agent hỗ trợ — NÊN dùng, vì token
       trên query string có thể lọt vào log của reverse proxy; token chỉ sống 15 phút nên rủi ro thấp.)

Giao thức tin nhắn (JSON):
  Server -> Agent: {"type":"command","command":{id,type,created_at,expires_at}}
                   {"type":"policy_updated","version":N}      # gợi ý: hãy gọi GET /policy
                   {"type":"ping"} / {"type":"pong"}
  Agent  -> Server: {"type":"ack","command_ids":[1,2]}  # đã xử lý lệnh
                    {"type":"ping"} / {"type":"pong"}
Token hết hạn (15 phút) thì server đóng kết nối mã 4401 -> agent refresh token rồi nối lại.
Khi vừa kết nối, server đẩy ngay các lệnh còn chờ (lệnh tạo lúc agent offline).
"""
import asyncio
import json
import logging
import time

from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from fastapi.concurrency import run_in_threadpool

from core.config import settings
from core.security import TokenError, decode_token
from database import SessionLocal
from models import Device
from services import commands as cmd_svc
from services.ws_manager import manager

log = logging.getLogger("ogk.ws")
router = APIRouter(tags=["websocket"])

MAX_MESSAGE_BYTES = 8192
WS_UNAUTHORIZED = 4401


def _authenticate(token: str | None, device_id: int) -> float | None:
    """Trả thời điểm hết hạn (epoch) của token nếu hợp lệ, ngược lại None.
    Token phải: đúng chữ ký, loại 'access', role 'device', sub == device_id trên URL (chống IDOR),
    và thiết bị còn active trong DB."""
    if not token:
        return None
    try:
        claims = decode_token(token, expected_type="access")
        if claims.get("role") != "device" or int(claims["sub"]) != device_id:
            return None
    except (TokenError, ValueError):
        return None
    with SessionLocal() as db:
        device = db.get(Device, device_id)
        if device is None or not device.is_active:
            return None
    return float(claims["exp"])


def _token_from(websocket: WebSocket) -> str | None:
    header = websocket.headers.get("authorization", "")
    if header.lower().startswith("bearer "):
        return header[7:].strip()
    return websocket.query_params.get("token")


def _load_pending(device_id: int) -> list[dict]:
    with SessionLocal() as db:
        return [cmd_svc.command_message(c) for c in cmd_svc.pending_commands(db, device_id)]


def _ack(device_id: int, ids: list[int]) -> None:
    with SessionLocal() as db:        # Session ngắn hạn: KHÔNG giữ Session suốt đời kết nối WS
        cmd_svc.ack_commands(db, device_id, ids)
        db.commit()


async def _keepalive(websocket: WebSocket, exp: float) -> None:
    """Gửi ping định kỳ và đóng kết nối khi access token hết hạn."""
    try:
        while True:
            remaining = exp - time.time()
            if remaining <= 0:
                await websocket.close(code=WS_UNAUTHORIZED, reason="token_expired")
                return
            await asyncio.sleep(min(settings.ws_ping_interval_sec, remaining))
            if exp - time.time() > 0:
                await websocket.send_json({"type": "ping"})
    except Exception:
        return


@router.websocket("/ws/device/{device_id}")
async def device_channel(websocket: WebSocket, device_id: int):
    exp = await run_in_threadpool(_authenticate, _token_from(websocket), device_id)
    if exp is None:
        await websocket.close(code=WS_UNAUTHORIZED)   # từ chối ngay ở bước bắt tay, chưa accept
        return

    await websocket.accept()
    await manager.connect(device_id, websocket)
    keepalive = asyncio.create_task(_keepalive(websocket, exp))
    try:
        for msg in await run_in_threadpool(_load_pending, device_id):   # lệnh tồn đọng lúc offline
            await websocket.send_json(msg)

        while True:
            raw = await websocket.receive_text()
            if len(raw) > MAX_MESSAGE_BYTES:
                await websocket.close(code=1009, reason="message_too_big")
                break
            try:
                data = json.loads(raw)
            except json.JSONDecodeError:
                continue
            kind = data.get("type") if isinstance(data, dict) else None
            if kind == "ping":
                await websocket.send_json({"type": "pong"})
            elif kind == "ack":
                ids = [i for i in data.get("command_ids", []) if isinstance(i, int)][:100]
                if ids:
                    await run_in_threadpool(_ack, device_id, ids)
    except WebSocketDisconnect:
        pass
    except Exception:
        log.exception("Lỗi WS device=%s", device_id)
    finally:
        keepalive.cancel()
        manager.disconnect(device_id, websocket)
