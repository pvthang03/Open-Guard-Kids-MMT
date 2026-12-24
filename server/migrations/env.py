"""Môi trường Alembic: dùng chung engine + metadata với ứng dụng.

- Không hardcode URL: lấy `database.engine` (đọc OGK_DATABASE_URL), hoặc một connection do code gọi
  truyền vào qua `config.attributes["connection"]` (dùng trong test để migrate DB tạm).
- `render_as_batch=True`: SQLite không hỗ trợ ALTER TABLE đầy đủ, chế độ batch tự tạo bảng mới + chép dữ liệu.
- Không gọi logging.fileConfig để migration chạy lúc khởi động server không ghi đè cấu hình log của app.
"""
from alembic import context

import models  # noqa: F401  (đăng ký mọi bảng vào Base.metadata)
from database import Base, engine

target_metadata = Base.metadata


def _run(connection) -> None:
    context.configure(connection=connection, target_metadata=target_metadata,
                      render_as_batch=True, compare_type=True)
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_offline() -> None:
    """`alembic upgrade head --sql`: chỉ in câu lệnh SQL, không kết nối DB."""
    context.configure(url=str(engine.url), target_metadata=target_metadata, literal_binds=True,
                      render_as_batch=True, dialect_opts={"paramstyle": "named"})
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    connection = context.config.attributes.get("connection")
    if connection is not None:
        _run(connection)
        return
    with engine.connect() as conn:
        _run(conn)


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
