"""Thiết lập môi trường test: DB SQLite tạm, khóa cố định, Argon2 nhẹ (chỉ cho test)."""
import base64
import os
import tempfile

# PHẢI đặt biến môi trường TRƯỚC khi import bất kỳ module nào của server (settings đọc lúc import)
_TMP = tempfile.mkdtemp(prefix="ogk_test_")
os.environ.update({
    "OGK_ENV": "dev",
    "OGK_DATABASE_URL": f"sqlite:///{_TMP}/test.db",
    "OGK_JWT_SECRET": "test-jwt-secret-" + "x" * 32,
    "OGK_POLICY_HMAC_KEY": "test-policy-hmac-" + "y" * 32,
    "OGK_AES_KEY": base64.urlsafe_b64encode(b"k" * 32).decode(),
    "OGK_ARGON2_MEMORY_KIB": "8192",        # nhẹ cho test; production dùng 65536
    "OGK_RATE_LIMIT_LOGIN": "100",
    "OGK_RATE_LIMIT_ENROLL": "100",
    "OGK_WS_PING_SEC": "30",
    "OGK_DISABLE_RETENTION": "1",
})

import pytest                                       # noqa: E402
from fastapi.testclient import TestClient           # noqa: E402

from core.ratelimit import limiter                  # noqa: E402
from database import Base, engine                   # noqa: E402
from main import app                                # noqa: E402

PASSWORD = "Mat-khau-manh-123"


@pytest.fixture(scope="session")
def client():
    with TestClient(app) as c:       # chạy lifespan: init_db + vòng retention
        yield c


@pytest.fixture(autouse=True)
def clean_state(client):
    """Mỗi test bắt đầu với DB trống và bộ đếm rate-limit sạch."""
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    limiter.reset()
    yield


# ───────────── Helper dùng chung ─────────────
def auth(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def make_parent(client, email="phuhuynh@example.com") -> dict:
    r = client.post("/auth/parent/register", json={"email": email, "password": PASSWORD})
    assert r.status_code == 201, r.text
    r = client.post("/auth/parent/login", json={"email": email, "password": PASSWORD})
    assert r.status_code == 200, r.text
    return auth(r.json()["access_token"])


def make_child(client, headers, name="Bé Na") -> int:
    r = client.post("/children", json={"name": name}, headers=headers)
    assert r.status_code == 201, r.text
    return r.json()["id"]


def make_device(client, headers, child_id, fingerprint="f" * 32) -> dict:
    """Tạo mã ghép đôi + enroll như một Agent thật. Trả {id, headers, refresh, secret}."""
    r = client.post("/devices/enrollment-codes", json={"child_id": child_id, "device_name": "PC"}, headers=headers)
    assert r.status_code == 201, r.text
    r = client.post("/auth/enroll", json={"enrollment_code": r.json()["enrollment_code"],
                                          "device_fingerprint": fingerprint})
    assert r.status_code == 200, r.text
    d = r.json()
    return {"id": d["device_id"], "headers": auth(d["access_token"]), "access": d["access_token"],
            "refresh": d["refresh_token"], "secret": d["device_secret"]}
