"""Giao diện cùng origin với API: không cần mở CORS hay máy chủ frontend riêng."""
from pathlib import Path

from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse

router = APIRouter(include_in_schema=False)
DASHBOARD = Path(__file__).resolve().parents[2] / "dashboard"
ASSETS = {"app.mjs": "text/javascript", "core.mjs": "text/javascript", "session.mjs": "text/javascript",
          "views.mjs": "text/javascript", "style.css": "text/css",
          "favicon.svg": "image/svg+xml"}
HEADERS = {
    "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                               "img-src 'self' data:; connect-src 'self'; object-src 'none'; "
                               "base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
}


@router.get("/")
def dashboard():
    return FileResponse(DASHBOARD / "index.html", headers=HEADERS)


@router.get("/dashboard/{asset}")
def dashboard_asset(asset: str):
    if asset not in ASSETS:
        raise HTTPException(404, "Không tìm thấy tài nguyên")
    return FileResponse(DASHBOARD / asset, media_type=ASSETS[asset], headers=HEADERS)
