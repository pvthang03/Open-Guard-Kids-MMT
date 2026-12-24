"""Dòng lệnh của OGK-Agent.

  python -m agent.service config --server https://192.168.1.10:8443 --pin <sha256>   (admin)
  python -m agent.service install         cài Windows Service + Recovery Options (admin)
  python -m agent.service start | stop    (admin)
  python -m agent.service enroll ABCD2345 ghép đôi với mã 8 ký tự phụ huynh tạo trên dashboard
  python -m agent.service status          trạng thái hiện tại (qua IPC)
  python -m agent.service uninstall       gỡ cài đặt hợp pháp: hỏi mật khẩu phụ huynh (F4)
  python -m agent.service run             chạy tiền cảnh (gỡ lỗi; chạy được cả trên Linux/macOS)
  python -m agent.service fingerprint https://host:8443   in mã SHA-256 chứng chỉ để ghim

Mọi thao tác cần bí mật (ghép đôi, gỡ) đều do SERVICE thực hiện; CLI chỉ gửi yêu cầu qua IPC. Nhờ vậy bí
mật thiết bị chỉ bao giờ nằm trong tiến trình SYSTEM (DPAPI phạm vi SYSTEM).
"""
from __future__ import annotations

import argparse
import getpass
import json
import subprocess
import sys
import time

from .config import IS_WINDOWS, SERVICE_NAME, AgentConfig, load_config


def _ipc(cfg: AgentConfig, path: str, body: dict | None = None, timeout: float = 30) -> dict:
    """Gọi HTTP nội bộ của service (127.0.0.1 + token cục bộ)."""
    from .ipc import IpcClient
    try:
        client = IpcClient.from_info("cli", cfg.ipc_info_path, timeout=timeout)
        _status, payload = client.call("GET" if body is None else "POST", path, body)
    except (OSError, ValueError) as e:
        sys.exit(f"Không kết nối được Agent (service chưa chạy?): {e}")
    return payload


def cmd_config(cfg: AgentConfig, a) -> None:
    if a.server:
        cfg.server_url = a.server
    if a.pin:
        cfg.server_cert_sha256 = a.pin.replace(":", "").lower()
    if a.ca:
        cfg.ca_file = a.ca
    if a.upstream:
        cfg.upstream_dns = [x.strip() for x in a.upstream.split(",") if x.strip()]
    if a.allow_http is not None:
        cfg.allow_insecure_http = a.allow_http
    if a.require_tray is not None:
        cfg.require_tray = a.require_tray
    if a.tray_command:
        cfg.tray_command = a.tray_command
    cfg.save()
    from . import winsys
    winsys.harden_dir(cfg.data_dir)
    print(json.dumps(cfg.to_json(), indent=2, ensure_ascii=False))


def cmd_install(cfg: AgentConfig, _a) -> None:
    if not IS_WINDOWS:
        sys.exit("Chỉ cài service được trên Windows. Trên máy khác dùng: python -m agent.service run")
    import win32service
    import win32serviceutil

    from . import winsys
    from .winservice import OGKService, class_string
    if not cfg.config_path.is_file():
        cfg.save()
    winsys.harden_dir(cfg.data_dir)
    try:
        win32serviceutil.InstallService(class_string(), SERVICE_NAME, OGKService._svc_display_name_,
                                        startType=win32service.SERVICE_AUTO_START,
                                        description=OGKService._svc_description_)
        print(f"Đã cài service {SERVICE_NAME} (LocalSystem, tự khởi động cùng Windows).")
    except win32service.error as e:
        if e.winerror != 1073:      # ERROR_SERVICE_EXISTS
            raise
        print("Service đã có sẵn — cập nhật cấu hình khôi phục.")
    # Recovery Options của SCM: chết bất thường -> khởi động lại sau 5 s, 5 s, 30 s; reset sau 1 ngày
    subprocess.run(["sc.exe", "failure", SERVICE_NAME, "reset=", "86400",
                    "actions=", "restart/5000/restart/5000/restart/30000"], check=False)
    subprocess.run(["sc.exe", "failureflag", SERVICE_NAME, "1"], check=False)
    print("Đã đặt Recovery Options: restart/5s, restart/5s, restart/30s.")


def _enrolled_on_disk(cfg: AgentConfig) -> bool:
    if not cfg.db_path.is_file():
        return False
    from .store import SECRETS_KEY, LocalStore
    st = LocalStore(cfg.db_path)
    try:
        return st.get(SECRETS_KEY) is not None
    finally:
        st.close()


def _remove_service() -> None:
    import win32serviceutil
    try:
        win32serviceutil.StopService(SERVICE_NAME)
    except Exception:
        pass
    for _ in range(30):
        try:
            if win32serviceutil.QueryServiceStatus(SERVICE_NAME)[1] == 1:   # SERVICE_STOPPED
                break
        except Exception:
            break
        time.sleep(1)
    win32serviceutil.RemoveService(SERVICE_NAME)
    print(f"Đã gỡ service {SERVICE_NAME}.")


def cmd_remove(cfg: AgentConfig, _a) -> None:
    if _enrolled_on_disk(cfg):
        sys.exit("Máy đang ghép đôi với phụ huynh. Hãy dùng: python -m agent.service uninstall "
                 "(cần mật khẩu phụ huynh, sự kiện gỡ được ghi lại).")
    _remove_service()


def cmd_uninstall(cfg: AgentConfig, _a) -> None:
    print("Gỡ cài đặt OpenGuard Kids cần MẬT KHẨU PHỤ HUYNH (việc gỡ sẽ được ghi vào nhật ký mà cả bố mẹ và con đều xem được).")
    pw = getpass.getpass("Mật khẩu phụ huynh: ")
    r = _ipc(cfg, "/v1/uninstall", {"parent_password": pw})
    if not r.get("ok"):
        err = r.get("error")
        msg = {"wrong_password": "Sai mật khẩu phụ huynh.",
               "locked": f"Tài khoản tạm khóa do nhập sai nhiều lần. Thử lại sau {r.get('retry_after') or 900} giây.",
               "server_unreachable": "Không kết nối được server — cần có mạng để xác nhận với phụ huynh."}
        sys.exit(msg.get(err, f"Không gỡ được: {err}"))
    print("Phụ huynh đã xác nhận. Agent đã trả DNS/tường lửa về nguyên trạng và xóa dữ liệu cục bộ.")
    if IS_WINDOWS:
        time.sleep(2)
        _remove_service()


def cmd_status(cfg: AgentConfig, _a) -> None:
    st = _ipc(cfg, "/v1/status")
    print(json.dumps(st, indent=2, ensure_ascii=False))
    if st.get("child_account_is_admin"):
        print("\nCẢNH BÁO: tài khoản đang dùng máy thuộc nhóm Administrators. Đề bài (F5) yêu cầu tài khoản của "
              "trẻ là tài khoản THƯỜNG — hãy đổi trong Settings > Accounts > Family & other users.")


def cmd_enroll(cfg: AgentConfig, a) -> None:
    r = _ipc(cfg, "/v1/enroll", {"code": a.code}, timeout=40)
    if r.get("enrolled"):
        print(f"Ghép đôi thành công: device_id = {r['device_id']}. Từ giờ biểu tượng OpenGuard Kids sẽ luôn hiển thị.")
    else:
        msg = {"invalid_code": "Mã ghép đôi sai hoặc đã hết hạn (mã chỉ dùng 1 lần, hạn 10 phút).",
               "already_enrolled": "Máy này đã được ghép đôi.",
               "server_unreachable": "Không kết nối được server."}
        sys.exit(msg.get(r.get("error"), f"Lỗi: {r}"))


def cmd_run(cfg: AgentConfig, _a) -> None:
    from .agent import Agent
    from .logsetup import setup_logging
    setup_logging(cfg, console=True)
    agent = Agent(cfg)
    try:
        agent.run()
    except KeyboardInterrupt:
        agent.stop("ctrl_c")


def cmd_fingerprint(_cfg: AgentConfig, a) -> None:
    from .api import fetch_fingerprint
    fp = fetch_fingerprint(a.url)
    print(fp)
    print("So mã này với: openssl x509 -in cert.pem -noout -fingerprint -sha256 (trên máy chủ) TRƯỚC khi ghim.")


def cmd_service_ctl(_cfg: AgentConfig, a) -> None:
    if not IS_WINDOWS:
        sys.exit("Chỉ dùng trên Windows.")
    import win32serviceutil
    (win32serviceutil.StartService if a.cmd == "start" else win32serviceutil.StopService)(SERVICE_NAME)
    print(f"{a.cmd}: OK")


def main(argv: list[str] | None = None) -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    p = argparse.ArgumentParser(prog="python -m agent.service", description="OpenGuard Kids Agent")
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("config", help="ghi cấu hình agent.json")
    c.add_argument("--server")
    c.add_argument("--pin", help="SHA-256 chứng chỉ server")
    c.add_argument("--ca", help="file CA tự ký (tùy chọn)")
    c.add_argument("--upstream", help="DNS upstream, phân tách dấu phẩy")
    c.add_argument("--allow-http", dest="allow_http", action=argparse.BooleanOptionalAction, default=None)
    c.add_argument("--require-tray", dest="require_tray", action=argparse.BooleanOptionalAction, default=None)
    c.add_argument("--tray-command")
    sub.add_parser("install")
    sub.add_parser("remove", help="gỡ service khi CHƯA ghép đôi (dev)")
    sub.add_parser("start")
    sub.add_parser("stop")
    sub.add_parser("run")
    sub.add_parser("status")
    sub.add_parser("uninstall")
    e = sub.add_parser("enroll")
    e.add_argument("code")
    f = sub.add_parser("fingerprint")
    f.add_argument("url")
    a = p.parse_args(argv)
    cfg = load_config()
    {"config": cmd_config, "install": cmd_install, "remove": cmd_remove, "start": cmd_service_ctl,
     "stop": cmd_service_ctl, "run": cmd_run, "status": cmd_status, "uninstall": cmd_uninstall,
     "enroll": cmd_enroll, "fingerprint": cmd_fingerprint}[a.cmd](cfg, a)


if __name__ == "__main__":
    main()
