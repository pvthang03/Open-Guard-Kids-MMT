"""Bộ đệm cục bộ SQLite (`%ProgramData%\\OpenGuardKids\\agent.db`, ACL chỉ SYSTEM/Administrators).

Hai bảng:
  kv      — giá trị JSON theo khóa: policy đã ký gần nhất, bộ đếm thời gian hôm nay, số thứ tự sự kiện,
            đồng hồ tin cậy, các id lệnh đã xử lý, và bí mật thiết bị (đã mã hóa DPAPI).
  events  — hàng đợi sự kiện chưa gửi lên server (chế độ ngoại tuyến).

Vì sao SQLite chứ không phải file JSON: ghi nguyên tử (mất điện giữa chừng không hỏng file), hàng đợi
có thứ tự, và WAL cho phép luồng DNS ghi sự kiện cùng lúc luồng đồng bộ đọc ra gửi đi.
"""
from __future__ import annotations

import base64
import json
import logging
import sqlite3
import threading
from pathlib import Path
from typing import Any

from . import winsys

log = logging.getLogger("ogk.store")

MAX_QUEUED_EVENTS = 20000      # ~ vài tuần ngoại tuyến; vượt thì bỏ sự kiện CŨ NHẤT (ghi log)
SECRETS_KEY = "secrets"


class LocalStore:
    def __init__(self, path: Path | str):
        self.path = Path(path)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(str(self.path), check_same_thread=False, isolation_level=None)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=NORMAL")
        self._db.execute("CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        self._db.execute("CREATE TABLE IF NOT EXISTS events ("
                         " id INTEGER PRIMARY KEY AUTOINCREMENT,"
                         " idem TEXT NOT NULL UNIQUE,"
                         " body TEXT NOT NULL)")

    def close(self) -> None:
        with self._lock:
            self._db.close()

    # ───────── kv ─────────
    def get(self, key: str, default: Any = None) -> Any:
        with self._lock:
            row = self._db.execute("SELECT value FROM kv WHERE key=?", (key,)).fetchone()
        return json.loads(row[0]) if row else default

    def set(self, key: str, value: Any) -> None:
        with self._lock:
            self._db.execute("INSERT INTO kv(key, value) VALUES(?, ?) "
                             "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                             (key, json.dumps(value, ensure_ascii=False)))

    def delete(self, key: str) -> None:
        with self._lock:
            self._db.execute("DELETE FROM kv WHERE key=?", (key,))

    def next_seq(self) -> int:
        """Số thứ tự đơn điệu tăng, bền qua khởi động lại — dùng làm idempotency_key.
        Không bao giờ quay về 0 (kể cả khi xóa dữ liệu) để khóa không trùng sự kiện cũ trên server."""
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                cur = self.get("event_seq", 0) + 1
                self.set("event_seq", cur)
                self._db.execute("COMMIT")
            except Exception:
                self._db.execute("ROLLBACK")
                raise
        return cur

    # ───────── bí mật (DPAPI) ─────────
    def save_secrets(self, secrets: dict) -> None:
        blob = winsys.protect(json.dumps(secrets).encode("utf-8"))
        self.set(SECRETS_KEY, base64.b64encode(blob).decode())

    def load_secrets(self) -> dict | None:
        raw = self.get(SECRETS_KEY)
        if not raw:
            return None
        try:
            return json.loads(winsys.unprotect(base64.b64decode(raw)).decode("utf-8"))
        except Exception:
            log.exception("Không giải mã được bí mật thiết bị (DPAPI) — cần ghép đôi lại")
            return None

    def clear_secrets(self) -> None:
        self.delete(SECRETS_KEY)

    # ───────── hàng đợi sự kiện ─────────
    def enqueue(self, event: dict) -> None:
        with self._lock:
            self._db.execute("INSERT OR IGNORE INTO events(idem, body) VALUES(?, ?)",
                             (event["idempotency_key"], json.dumps(event, ensure_ascii=False)))
            n = self._db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            if n > MAX_QUEUED_EVENTS:
                drop = n - MAX_QUEUED_EVENTS
                self._db.execute("DELETE FROM events WHERE id IN (SELECT id FROM events ORDER BY id LIMIT ?)", (drop,))
                log.warning("Hàng đợi sự kiện đầy: bỏ %d sự kiện cũ nhất", drop)

    def peek_events(self, limit: int = 500) -> list[tuple[int, dict]]:
        with self._lock:
            rows = self._db.execute("SELECT id, body FROM events ORDER BY id LIMIT ?", (limit,)).fetchall()
        return [(r[0], json.loads(r[1])) for r in rows]

    def delete_events(self, ids: list[int]) -> None:
        if not ids:
            return
        with self._lock:
            self._db.executemany("DELETE FROM events WHERE id=?", [(i,) for i in ids])

    def queued_count(self) -> int:
        with self._lock:
            return self._db.execute("SELECT COUNT(*) FROM events").fetchone()[0]

    def wipe_child_data(self) -> None:
        """Lệnh WIPE_LOCAL_DATA (nút "Xóa toàn bộ dữ liệu của con tôi"): xóa hàng đợi sự kiện và mọi
        số liệu sử dụng cục bộ. GIỮ policy, bí mật thiết bị và event_seq (để máy tiếp tục hoạt động)."""
        with self._lock:
            self._db.execute("DELETE FROM events")
            for k in ("usage", "app_sessions"):
                self._db.execute("DELETE FROM kv WHERE key=?", (k,))
            self._db.execute("VACUUM")
