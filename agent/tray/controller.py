"""Logic Tray độc lập GUI, chỉ giữ token child-view trong bộ nhớ.

Không đọc agent.db/agent.json và không nhận token đầy đủ của service. Mọi thao tác
ghép/gỡ đi qua IPC; truy cập server dùng cùng cơ chế ghim chứng chỉ với agent.
"""
from __future__ import annotations

import http.client
import json
import math
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

from agent.service.api import check_transport, open_socket
from agent.service.config import AgentConfig
from agent.service.ipc import IpcClient


class TrayError(Exception):
    """Thông báo có thể hiển thị trực tiếp cho trẻ/phụ huynh."""


def countdown(seconds: float | None) -> str:
    if seconds is None:
        return "Không giới hạn"
    value = max(0, int(seconds))
    hours, rest = divmod(value, 3600)
    minutes, sec = divmod(rest, 60)
    return f"{hours:02d}:{minutes:02d}:{sec:02d}" if hours else f"{minutes:02d}:{sec:02d}"


def status_text(status: dict) -> str:
    if not status.get("enrolled"):
        return "Máy chưa ghép đôi — chưa ghi nhận hoạt động."
    reason = {"quota": "hết thời gian hôm nay", "schedule": "ngoài khung giờ", "parent": "bố mẹ vừa khóa máy"}
    if status.get("state") == "locked":
        return "Máy đã khóa: " + reason.get(status.get("lock_reason"), "theo luật gia đình") + "."
    if status.get("state") == "grace":
        return f"Em còn {status.get('grace_left_sec', 0)} giây để lưu bài."
    if status.get("state") == "paused":
        return "Bố mẹ đang tạm dừng kiểm soát (tạm nghỉ 2 giờ). Thời gian này không tính vào giờ dùng máy."
    return "Em đang trong giờ được dùng máy."


def notice_text(note: dict) -> str:
    if note.get("message"):
        return str(note["message"])
    if note.get("kind") == "warning":
        return f"Còn {note.get('minutes_left', 0)} phút. Em nhớ lưu bài nhé!"
    return "Bố mẹ vừa cập nhật thông tin cho em."


def checked_ipc(client, method: str, path: str, body: dict | None = None, timeout: float = 15) -> dict:
    status, result = client.call(method, path, body, timeout=timeout)
    if status >= 400:
        errors = {
            "not_enrolled": "Máy chưa được ghép đôi với bố mẹ.",
            "wrong_password": "Mật khẩu phụ huynh chưa đúng.",
            "invalid_code": "Mã ghép đôi chưa đúng hoặc đã hết hạn.",
            "already_enrolled": "Máy đã được ghép đôi.",
            "server_unreachable": "Chưa kết nối được máy chủ. Em thử lại sau nhé.",
            "locked": "Tạm khóa vì nhập sai nhiều lần. Bố mẹ vui lòng thử lại sau.",
        }
        raise TrayError(errors.get(result.get("error"), f"Service chưa hoàn tất yêu cầu ({status})."))
    return result


def child_request_body(kind: str, subject: str = "", message: str = "") -> dict:
    if kind not in ("more_time", "unblock"):
        raise TrayError("Loại yêu cầu không hợp lệ.")
    subject = subject.strip()
    if kind == "unblock" and (not subject or len(subject) > 253 or any(c.isspace() or c in '/\\?#@' for c in subject)):
        raise TrayError("Em nhập tên miền hoặc tên ứng dụng thôi nhé, không dán cả đường dẫn.")
    message = message.strip()
    if len(message) > 200:
        raise TrayError("Lời nhắn dài tối đa 200 ký tự.")
    return {"type": kind, "subject": subject if kind == "unblock" else None, "message": message or None}


@dataclass
class RequestResult:
    request: dict
    event_recorded: bool


class TrayController:
    def __init__(self, ipc_factory=None, transport=None):
        self.ipc_factory = ipc_factory or (lambda: IpcClient.from_info("tray", timeout=8))
        self.transport = transport or self._https
        self._request_lock = threading.Lock()

    def ipc(self, method: str, path: str, body: dict | None = None, timeout: float = 15) -> dict:
        return checked_ipc(self.ipc_factory(), method, path, body, timeout)

    @staticmethod
    def _https(info: dict, method: str, path: str, body: dict | None) -> dict:
        url = urlparse(info["server_url"])
        if url.scheme not in ("http", "https") or not url.hostname or url.username or url.password:
            raise TrayError("Địa chỉ máy chủ không hợp lệ.")
        # HTTP chỉ dành cho máy phát triển loopback; bản Windows dùng HTTPS đã ghim.
        allow_http = url.scheme == "http" and url.hostname in ("127.0.0.1", "localhost", "::1")
        cfg = AgentConfig(server_url=info["server_url"], server_cert_sha256=info.get("server_cert_sha256"),
                          allow_insecure_http=allow_http)
        check_transport(cfg)
        conn = http.client.HTTPConnection(url.hostname, url.port or (443 if url.scheme == "https" else 80), timeout=15)
        conn.sock = open_socket(cfg)
        try:
            data = json.dumps(body, ensure_ascii=False).encode("utf-8") if body is not None else None
            conn.request(method, path, body=data, headers={"Authorization": f"Bearer {info['access_token']}",
                         "Content-Type": "application/json", "Accept": "application/json"})
            response = conn.getresponse()
            raw = response.read(2 * 1024 * 1024)
            result = json.loads(raw) if raw else {}
            if response.status >= 400:
                detail = result.get("detail") if isinstance(result, dict) else None
                if response.status == 429:
                    raise TrayError("Em chờ một chút để bố mẹ trả lời rồi gửi tiếp nhé.")
                raise TrayError(detail if isinstance(detail, str) else f"Chưa hoàn tất yêu cầu ({response.status}).")
            return result
        finally:
            conn.close()

    def server(self, method: str, path: str, body: dict | None = None) -> dict | list:
        info = self.ipc("POST", "/v1/child-token")
        return self.transport(info, method, path, body)

    def transparency(self) -> dict:
        info = self.ipc("POST", "/v1/child-token")
        device = int(info["device_id"])
        return {
            "report": self.transport(info, "GET", f"/reports/device/{device}?days=1", None),
            "policy": self.transport(info, "GET", f"/policy/{device}", None),
            "audit": self.transport(info, "GET", f"/audit/device/{device}?limit=50", None),
            "requests": self.transport(info, "GET", f"/requests/device/{device}", None),
            "tasks": self.transport(info, "GET", f"/tasks/device/{device}", None),
        }

    def tasks(self) -> list:
        info = self.ipc("POST", "/v1/child-token")
        return self.transport(info, "GET", f"/tasks/device/{int(info['device_id'])}", None)

    def claim_task(self, task_id: int) -> dict:
        """Trẻ bấm 'Em đã làm xong' — chỉ báo xong, bố mẹ mới quyết định thưởng giờ (F1)."""
        return self.server("POST", f"/tasks/{int(task_id)}/claim")

    def request(self, kind: str, subject: str = "", message: str = "") -> RequestResult:
        body = child_request_body(kind, subject, message)
        # Gửi tuần tự để nhấp nhanh không tạo các yêu cầu trùng trong cùng phiên UI.
        with self._request_lock:
            result = self.server("POST", "/requests", body)
            try:
                self.ipc("POST", "/v1/child-request", {"kind": kind, "subject": body["subject"]})
            except (OSError, ValueError, TrayError):
                # Server đã nhận: không báo thất bại khiến trẻ gửi trùng vì bước ghi sự kiện lỗi.
                return RequestResult(result, False)
        return RequestResult(result, True)


def minutes_text(minutes) -> str:
    """Số phút (có thể lẻ, vd 126.1) -> '2 giờ 7 phút' / '12 phút': cùng cách làm tròn lên với dashboard."""
    total = max(0, math.ceil(float(minutes or 0)))
    return f"{total // 60} giờ {total % 60} phút" if total >= 60 else f"{total} phút"


def transparency_text(data: dict) -> dict[str, str]:
    report = data["report"]
    policy = data["policy"]
    config = policy["config"]
    daily = ["Chi tiết:", f"Hôm nay em đã dùng máy {minutes_text(report['total_usage_minutes'])}.",
             "Bố mẹ xem cùng những số liệu này.", "", "Ứng dụng em đã dùng:"]
    daily += [f"• {r['subject']}: {minutes_text(r['minutes'])}" for r in report.get("top_apps", [])] or ["Chưa có ứng dụng nào."]
    daily += ["", "Trang web em đã mở (máy đếm mỗi lần kết nối tới trang, nên có thể nhiều hơn số lần em mở):"]
    daily += [f"• {r['subject']}: {r['count']} lần" for r in report.get("top_domains", [])] or ["Chưa có trang web nào."]
    quota = config["daily_quota"]
    rules = [f"Luật phiên bản {policy['version']}, do bố mẹ đặt.",
             f"Ngày thường: {quota['weekday_minutes']} phút. Cuối tuần: {quota['weekend_minutes']} phút.",
             "", "Lịch được dùng:"]
    names = ["Thứ hai", "Thứ ba", "Thứ tư", "Thứ năm", "Thứ sáu", "Thứ bảy", "Chủ nhật"]
    for name, row in zip(names, config["weekly_schedule"]):
        ranges, start = [], None
        for slot, allowed in enumerate([*row, 0]):
            if allowed and start is None:
                start = slot
            elif not allowed and start is not None:
                ranges.append(f"{start//2:02d}:{'30' if start%2 else '00'}–{slot//2:02d}:{'30' if slot%2 else '00'}")
                start = None
        rules.append(f"{name}: {', '.join(ranges) or 'Không có giờ được dùng'}")
    category_names = {"education":"Học tập", "entertainment":"Giải trí", "social_network":"Mạng xã hội",
                      "games":"Trò chơi", "age_inappropriate":"Không phù hợp lứa tuổi", "uncategorized":"Chưa phân loại"}
    domains, apps = config.get("domains", {}), config.get("apps", {})
    rules += ["", "Trang bị chặn: " + (", ".join(domains.get("blacklist", [])) or "Không có"),
              "Trang được phép: " + (", ".join(domains.get("whitelist", [])) or "Không có danh sách riêng"),
              "Nhóm bị chặn: " + (", ".join(category_names.get(c,c) for c in domains.get("blocked_categories", [])) or "Không có"),
              "Tìm kiếm an toàn: " + ("Bật" if domains.get("enforce_safesearch") else "Tắt"),
              "Ứng dụng bị chặn: " + (", ".join(r["name"] for r in apps.get("blacklist", [])) or "Không có"),
              "Ứng dụng được phép: " + (", ".join(r["name"] for r in apps.get("whitelist", [])) or "Không có danh sách riêng"),
              "Chế độ ứng dụng: " + ("Chỉ được dùng danh sách cho phép" if apps.get("mode") == "whitelist" else "Chặn các ứng dụng được liệt kê")]
    for category, minutes in config.get("category_budgets_minutes", {}).items():
        rules.append(f"Thời gian nhóm {category_names.get(category,category)}: {minutes} phút/ngày")
    actions = {"policy.update":"Bố mẹ cập nhật luật", "command.send":"Bố mẹ gửi lệnh", "device.enroll":"Ghép đôi máy",
               "request.create":"Em gửi lời nhắn", "request.decide":"Bố mẹ trả lời", "child.data_delete":"Xóa dữ liệu hoạt động",
               "task.create":"Bố mẹ giao nhiệm vụ", "task.claim":"Em báo đã làm xong nhiệm vụ", "task.reward":"Bố mẹ thưởng giờ",
               "task.cancel":"Bố mẹ hủy nhiệm vụ"}
    def local_time(value):
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone(timedelta(hours=7))).strftime("%d/%m/%Y %H:%M")
        except (ValueError, TypeError):
            return str(value)
    audit = [f"{local_time(r['timestamp'])} · {actions.get(r['action'],r['action'])}\nTrước: {json.dumps(r.get('old_value'),ensure_ascii=False)}\n"
             f"Sau: {json.dumps(r.get('new_value'),ensure_ascii=False)}\n" for r in data.get("audit", [])]
    requests = [f"{local_time(r['created_at'])} · {'Xin thêm giờ' if r['type']=='more_time' else 'Báo chặn nhầm'} "
                f"{r.get('subject') or ''}\nTrạng thái: { {'pending':'Đang chờ','approved':'Đã đồng ý','denied':'Chưa đồng ý'}.get(r['status'],r['status'])}"
                f"\nBố mẹ: {r.get('parent_reply') or 'Chưa có lời nhắn.'}\n" for r in data.get("requests", [])]
    task_status = {"open": "Chưa xong", "claimed": "Em đã báo xong, chờ bố mẹ xác nhận", "rewarded": "Đã được thưởng"}
    tasks = [f"• {t['title']} — thưởng {t['reward_minutes']} phút\n  {task_status.get(t['status'], t['status'])}"
             for t in data.get("tasks", [])]
    return {"Hôm nay của em": "\n".join(daily), "Luật của gia đình": "\n".join(rules),
            "Nhiệm vụ của em": "\n".join(tasks) or "Bố mẹ chưa giao nhiệm vụ nào.",
            "Bố mẹ thay đổi gì?": "\n".join(audit) or "Chưa có thay đổi.",
            "Lời nhắn của em": "\n".join(requests) or "Em chưa gửi yêu cầu nào."}
