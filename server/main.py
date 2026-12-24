"""OGK-Server — điểm khởi động FastAPI.

Chạy dev:   uvicorn main:app --reload --port 8000
Chạy thật:  uvicorn main:app --host 0.0.0.0 --port 8443 --ssl-keyfile key.pem --ssl-certfile cert.pem --workers 1
            (TLS 1.2+; MỘT worker vì danh sách WebSocket nằm trong RAM)
"""
import asyncio
import logging
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.concurrency import run_in_threadpool
from fastapi.middleware.cors import CORSMiddleware

from core.config import settings
from database import SessionLocal, init_db
from routers import admin, auth, dashboard, device, parent, reports, requests, tasks, websocket
from services.retention import purge_expired

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("ogk")
RETENTION_INTERVAL_SEC = 6 * 3600


def _purge_job() -> None:
    with SessionLocal() as db:
        stats = purge_expired(db, settings.retention_days)
    log.info("Retention: đã xóa %s", stats)


async def _retention_loop() -> None:
    """Tác vụ nền: tự xóa sự kiện quá %s ngày (F3)."""
    while True:
        try:
            await run_in_threadpool(_purge_job)
        except Exception:
            log.exception("Retention job lỗi")
        await asyncio.sleep(RETENTION_INTERVAL_SEC)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    # OGK_DISABLE_RETENTION=1 chỉ dùng khi chạy test
    task = None if os.environ.get("OGK_DISABLE_RETENTION") == "1" else asyncio.create_task(_retention_loop())
    yield
    if task:
        task.cancel()


app = FastAPI(title="OpenGuard Kids — OGK-Server", version="1.1.0", lifespan=lifespan)

if settings.cors_origins:     # mặc định TẮT CORS; chỉ bật cho origin của dashboard được khai báo
    app.add_middleware(CORSMiddleware, allow_origins=list(settings.cors_origins),
                       allow_methods=["GET", "POST", "PUT", "DELETE"], allow_headers=["Authorization", "Content-Type"])


@app.middleware("http")
async def security_headers(request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Cache-Control", "no-store")      # không cache dữ liệu của trẻ
    return response


app.include_router(auth.router)
app.include_router(device.router)
app.include_router(parent.router)
app.include_router(reports.router)
app.include_router(requests.router)
app.include_router(tasks.router)
app.include_router(admin.router)
app.include_router(websocket.router)
app.include_router(dashboard.router)


@app.get("/health", tags=["meta"])
def health():
    return {"status": "ok"}
