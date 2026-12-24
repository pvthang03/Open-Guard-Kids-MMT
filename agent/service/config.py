"""Cấu hình Agent.

File cấu hình nằm trong thư mục dữ liệu (`%ProgramData%\\OpenGuardKids\\agent.json`). Thư mục này
được đặt ACL chỉ SYSTEM + Administrators (xem winsys.harden_dir) nên trẻ (tài khoản thường)
KHÔNG sửa được địa chỉ server hay mã ghim chứng chỉ để trỏ Agent tới một server giả.

Biến môi trường OGK_AGENT_DATA đổi thư mục dữ liệu — chỉ dùng khi phát triển/kiểm thử.
"""
from __future__ import annotations

import json
import logging
import os
import sys
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path

log = logging.getLogger("ogk.config")

IS_WINDOWS = sys.platform == "win32"
SERVICE_NAME = "OGKAgent"
PACKAGE_ROOT = Path(__file__).resolve().parents[2]       # thư mục chứa gói `agent/`
DATA_FILES = Path(__file__).resolve().parent / "data"    # categories.json


def default_data_dir() -> Path:
    env = os.environ.get("OGK_AGENT_DATA")
    if env:
        return Path(env)
    if IS_WINDOWS:
        return Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "OpenGuardKids"
    return Path.home() / ".ogk-agent"       # chỉ để dev trên Linux/macOS


def public_dir(data_dir: Path | None = None) -> Path:
    return (data_dir or default_data_dir()) / "public"


def ipc_info_path(data_dir: Path | None = None) -> Path:
    """{"host","port","token"} — Tray UI (quyền user) đọc file này để kết nối service."""
    return public_dir(data_dir) / "ipc.json"


@dataclass
class AgentConfig:
    # ── Kết nối server ──
    server_url: str = "https://ogk-server:8443"
    server_cert_sha256: str | None = None    # ghim chứng chỉ (F5). Lấy bằng: python -m agent.service fingerprint <url>
    ca_file: str | None = None               # tùy chọn: CA tự ký của phòng lab (kiểm chuỗi + ghim)
    allow_insecure_http: bool = False        # CHỈ cho dev (http://localhost). Bản chạy thật phải là https
    request_timeout_sec: float = 10.0
    heartbeat_sec: int = 60                  # đề bài: 60 giây

    # ── DNS proxy ──
    dns_enabled: bool = True
    dns_listen: list[str] = field(default_factory=lambda: ["127.0.0.1", "::1"])
    dns_port: int = 53
    upstream_dns: list[str] = field(default_factory=list)   # rỗng = dùng DNS gốc của máy (lưu lúc cài)
    # Dự phòng khi không biết DNS gốc: mặc định RỖNG -> dùng gateway của mạng nội bộ. KHÔNG mặc định gửi truy vấn
    # tới dịch vụ công cộng (1.1.1.1/8.8.8.8): danh mục cấm của đề — không gửi dữ liệu tới bên thứ ba.
    fallback_upstream_dns: list[str] = field(default_factory=list)

    # ── Mạng hệ thống (Windows) ──
    manage_network: bool = True              # đặt DNS = 127.0.0.1, tường lửa chống vượt rào, chính sách DoH trình duyệt

    # ── Thời gian ──
    tz_offset_minutes: int = 420             # "ngày" của trẻ tính theo giờ VN (UTC+7), KHÔNG theo múi giờ máy (trẻ đổi được)
    clock_jump_threshold_sec: int = 60       # lệch giữa đồng hồ hệ thống và monotonic quá ngưỡng này = bị chỉnh giờ
    server_skew_warn_sec: int = 120          # lệch so với server quá ngưỡng này thì ghi sự kiện (DOCUMENT §5.7)

    # ── Kênh nội bộ cho Tray UI / probe ──
    ipc_host: str = "127.0.0.1"
    ipc_port: int = 47653

    # ── Minh bạch / chống lạm dụng (NT1, F5) ──
    require_tray: bool = True                # không hiển thị được biểu tượng -> agent tự dừng
    tray_command: str | None = None          # lệnh mở Tray UI trong phiên của trẻ (Vinh cung cấp). None = mặc định
    probe_enabled: bool = True               # tiến trình đo thời gian rảnh/ứng dụng tiền cảnh

    log_level: str = "INFO"

    # Đường dẫn (không lưu vào file)
    data_dir: Path = field(default_factory=default_data_dir, repr=False)

    # ── Đường dẫn suy ra ──
    @property
    def config_path(self) -> Path:
        return self.data_dir / "agent.json"

    @property
    def db_path(self) -> Path:
        return self.data_dir / "agent.db"

    @property
    def log_path(self) -> Path:
        return self.data_dir / "logs" / "agent.log"

    @property
    def public_dir(self) -> Path:
        """Thư mục duy nhất mà tài khoản thường được ĐỌC: chứa thông tin kết nối IPC cho Tray UI/probe."""
        return public_dir(self.data_dir)

    @property
    def ipc_info_path(self) -> Path:
        return ipc_info_path(self.data_dir)

    def to_json(self) -> dict:
        d = asdict(self)
        d.pop("data_dir", None)
        return d

    def save(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        tmp = self.config_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.to_json(), indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, self.config_path)


def load_config(data_dir: Path | None = None) -> AgentConfig:
    """Đọc agent.json; khóa lạ bị bỏ qua (kèm cảnh báo) để file cũ/mới vẫn đọc được."""
    data_dir = data_dir or default_data_dir()
    cfg = AgentConfig(data_dir=data_dir)
    path = cfg.config_path
    if path.is_file():
        raw = json.loads(path.read_text(encoding="utf-8"))
        known = {f.name for f in fields(AgentConfig)} - {"data_dir"}
        for k, v in raw.items():
            if k in known:
                setattr(cfg, k, v)
            else:
                log.warning("Bỏ qua khóa cấu hình không biết: %s", k)
    if cfg.server_cert_sha256:
        cfg.server_cert_sha256 = cfg.server_cert_sha256.replace(":", "").strip().lower()
    return cfg
