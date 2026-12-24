"""Chạy OGK-Agent THẬT trong một tiến trình riêng nhưng KHÔNG đụng vào hệ thống — dùng để đo M4/M5 trên máy dev
không có quyền admin, mà vẫn đo được CPU/RAM của riêng tiến trình Agent.

  python agent/tools/agent_sandbox.py --data <thư mục tạm> --server http://127.0.0.1:8000 --dns-port 5353 \
      --upstream 192.168.1.1:53 [--heartbeat 60] [--log-file agent.log]

Khác với Windows Service thật ở đúng 4 điểm (đều để an toàn cho máy đang dùng):
  • không đặt ACL lên thư mục dữ liệu;   • không khóa / ngắt phiên Windows (lệnh khóa chỉ ghi log);
  • không kết thúc tiến trình nào (App Controller vẫn quét thật);   • không sửa DNS card mạng / tường lửa.
Mọi phần còn lại (DNS proxy, đếm giờ, heartbeat, WebSocket, kiểm HMAC, bộ đệm SQLite, IPC) chạy y như service.
Dừng: kết thúc tiến trình (đó cũng là kịch bản M5-K3 "Agent bị kết thúc").
"""
from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from agent.service import winsys   # noqa: E402

log = logging.getLogger("ogk.sandbox")


def make_safe() -> None:
    winsys.harden_dir = lambda path, users_can_read=False: (Path(path).mkdir(parents=True, exist_ok=True), False)[1]
    winsys.lock_session = lambda session_id: log.warning("SANDBOX: bỏ qua khóa phiên %s", session_id) or True
    winsys.launch_in_session = lambda *a, **k: None
    winsys.active_console_session = lambda: 1


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", type=Path, required=True)
    ap.add_argument("--server", required=True)
    ap.add_argument("--dns-port", type=int, required=True)
    ap.add_argument("--upstream", required=True, help="DNS gốc, dạng ip:53")
    ap.add_argument("--heartbeat", type=int, default=60)
    ap.add_argument("--log-file", type=Path)
    a = ap.parse_args()

    handlers = [logging.FileHandler(a.log_file, encoding="utf-8")] if a.log_file else [logging.StreamHandler()]
    logging.basicConfig(level=logging.INFO, handlers=handlers,
                        format="%(asctime)s.%(msecs)03d %(levelname)s %(name)s: %(message)s", datefmt="%H:%M:%S")
    make_safe()
    from agent.service.agent import Agent
    from agent.service.apps import AppController
    from agent.service.config import AgentConfig
    from agent.service.domains import default_classifier

    cfg = AgentConfig(data_dir=a.data, server_url=a.server, allow_insecure_http=True, heartbeat_sec=a.heartbeat,
                      dns_listen=["127.0.0.1"], dns_port=a.dns_port, ipc_port=0, upstream_dns=[a.upstream],
                      manage_network=False, require_tray=False, probe_enabled=False)
    classifier = default_classifier()
    agent = Agent(cfg, classifier=classifier, app_controller=AppController(classifier, kill=lambda p: False))
    reason = agent.run()
    log.info("Agent dừng: %s", reason)


if __name__ == "__main__":
    main()
