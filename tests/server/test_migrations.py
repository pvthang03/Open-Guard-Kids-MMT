"""Migration (đề bài mục 8: "/server … migration") — lược đồ do Alembic tạo phải khớp models.py.

Nếu ai đó sửa models.py mà quên `alembic revision --autogenerate`, test này đỏ ngay.
"""
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import create_engine, inspect

from database import Base, alembic_config

TABLES = {"parents", "children", "devices", "policies", "events", "commands", "child_requests", "audit_logs"}


def _migrate(conn, target: str, downgrade: bool = False) -> None:
    cfg = alembic_config()
    cfg.attributes["connection"] = conn          # migrate DB tạm, không đụng DB của ứng dụng
    (command.downgrade if downgrade else command.upgrade)(cfg, target)


def test_migrations_match_models_and_are_reversible(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'migrate.db'}")
    with engine.begin() as conn:
        _migrate(conn, "head")
        assert TABLES <= set(inspect(conn).get_table_names())
        diff = compare_metadata(MigrationContext.configure(conn, opts={"compare_type": True}), Base.metadata)
        assert diff == [], f"models.py lệch migration, cần tạo revision mới: {diff}"

        _migrate(conn, "base", downgrade=True)                     # gỡ hết
        assert not TABLES & set(inspect(conn).get_table_names())
        _migrate(conn, "head")                                     # dựng lại được
        assert TABLES <= set(inspect(conn).get_table_names())
    engine.dispose()
