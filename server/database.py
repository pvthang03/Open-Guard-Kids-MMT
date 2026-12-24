"""Cấu hình kết nối SQLite + SQLAlchemy.

Chế độ WAL (Write-Ahead Logging): ghi vào file log riêng thay vì khóa cả file DB,
nên nhiều heartbeat (đọc/ghi) từ các agent có thể chạy song song mà không bị
"database is locked". Các PRAGMA được đặt ở mỗi kết nối mới qua event 'connect'.
"""
from pathlib import Path

from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from core.config import settings

_is_sqlite = settings.database_url.startswith("sqlite")


class Base(DeclarativeBase):
    pass


engine = create_engine(
    settings.database_url,
    # FastAPI chạy endpoint đồng bộ trong threadpool -> cho phép dùng kết nối liên thread
    connect_args={"check_same_thread": False} if _is_sqlite else {},
)

if _is_sqlite:
    @event.listens_for(engine, "connect")
    def _sqlite_pragmas(dbapi_conn, _record):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL")      # bật WAL
        cur.execute("PRAGMA synchronous=NORMAL")    # an toàn đủ dùng với WAL, nhanh hơn FULL
        cur.execute("PRAGMA foreign_keys=ON")       # SQLite mặc định TẮT ràng buộc khóa ngoại!
        cur.execute("PRAGMA busy_timeout=5000")     # chờ tối đa 5s khi DB đang bị khóa ghi
        cur.close()

SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def get_db():
    """Dependency: mỗi request một Session, luôn đóng khi xong."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"


def alembic_config():
    """Cấu hình Alembic dựng bằng code (không phụ thuộc thư mục đang đứng khi chạy server/test)."""
    from alembic.config import Config
    cfg = Config()
    cfg.set_main_option("script_location", str(MIGRATIONS_DIR))
    return cfg


def init_db() -> None:
    """Đưa lược đồ CSDL lên phiên bản migration mới nhất (`alembic upgrade head`).

    Dùng migration thay vì `create_all` để DB đang có dữ liệu được NÂNG CẤP khi models thay đổi,
    thay vì phải xóa đi tạo lại. DB mới tinh cũng đi qua đúng con đường này."""
    from alembic import command
    command.upgrade(alembic_config(), "head")


def reset_db() -> None:
    """Xóa sạch mọi bảng (kể cả bảng `alembic_version`) rồi migrate lại từ đầu. CHỈ dùng cho dev/demo."""
    import models  # noqa: F401  (đăng ký các bảng vào Base.metadata)
    Base.metadata.drop_all(bind=engine)
    with engine.begin() as conn:
        conn.execute(text("DROP TABLE IF EXISTS alembic_version"))
    init_db()
