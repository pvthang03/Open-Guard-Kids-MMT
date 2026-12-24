"""Ghi log ra %ProgramData%\\OpenGuardKids\\logs\\agent.log (xoay vòng 5 × 1 MB).

Log KHÔNG chứa token, mật khẩu, device_secret hay mã ghép đôi (ASVS V7.1); thư mục log nằm trong thư mục
dữ liệu đã đặt ACL SYSTEM/Administrators.
"""
from __future__ import annotations

import logging
import logging.handlers
import sys

from .config import AgentConfig

FORMAT = "%(asctime)s %(levelname)s %(name)s: %(message)s"


def setup_logging(cfg: AgentConfig, console: bool = False) -> None:
    root = logging.getLogger()
    root.setLevel(getattr(logging, str(cfg.log_level).upper(), logging.INFO))
    for h in list(root.handlers):
        root.removeHandler(h)
    cfg.log_path.parent.mkdir(parents=True, exist_ok=True)
    fh = logging.handlers.RotatingFileHandler(cfg.log_path, maxBytes=1_000_000, backupCount=5, encoding="utf-8")
    fh.setFormatter(logging.Formatter(FORMAT))
    root.addHandler(fh)
    if console:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sh = logging.StreamHandler(sys.stdout)
        sh.setFormatter(logging.Formatter(FORMAT))
        root.addHandler(sh)
