# OGK-Agent Service — Windows Agent Core

> Phụ trách: **Hùng** · Python 3.11+ · pywin32 + psutil + websocket-client · chạy dưới **LocalSystem**
>
## 1. Cài trên máy Windows của trẻ (≈ 5 phút)

**Chuẩn bị:** server đã chạy với TLS (xem [server/README.md](../../server/README.md)), Python 3.11+ cài *for all users* + *Add to PATH*, tài khoản Windows của trẻ là **tài khoản thường** (không thuộc Administrators).

```powershell
# 1) Lấy mã SHA-256 chứng chỉ server để ghim (so với: openssl x509 -in cert.pem -noout -fingerprint -sha256)
python -m agent.service fingerprint https://192.168.1.10:8443

# 2) PowerShell "Run as Administrator", tại thư mục gốc dự án:
.\agent\install.ps1 -Server https://192.168.1.10:8443 -Pin <sha256> -Code <mã 8 ký tự từ dashboard>
```

`install.ps1` chép mã vào `C:\Program Files\OpenGuardKids` (Users chỉ đọc), cài thư viện, ghi cấu hình vào `%ProgramData%\OpenGuardKids` (ACL SYSTEM/Administrators), cài service `OGKAgent` + Recovery Options, khởi động và ghép đôi.

| Lệnh (chạy trong `C:\Program Files\OpenGuardKids`) | Tác dụng |
|---|---|
| `python -m agent.service status` | Trạng thái: đã ghép đôi, thời gian còn lại, policy, online… |
| `python -m agent.service enroll ABCD2345` | Ghép đôi (mã do phụ huynh tạo, hạn 10 phút) |
| `python -m agent.service uninstall` | **Gỡ hợp pháp**: hỏi mật khẩu phụ huynh, server ghi sự kiện gỡ, trả DNS/tường lửa về nguyên trạng, gỡ service |
| `python -m agent.service run` | Chạy tiền cảnh để gỡ lỗi (chạy được cả trên Linux/macOS, không đụng mạng hệ thống) |
| `sc.exe qfailure OGKAgent` | Xem Recovery Options (restart 5 s / 5 s / 30 s) |

Log: `%ProgramData%\OpenGuardKids\logs\agent.log`.

**Chạy thử trên máy dev không có TLS** (chỉ để phát triển):
```bash
export OGK_AGENT_DATA=/tmp/ogk-agent
python -m agent.service config --server http://127.0.0.1:8000 --allow-http --no-require-tray
# sửa /tmp/ogk-agent/agent.json: "dns_port": 5353, "manage_network": false
python -m agent.service run            # cửa sổ 1
python -m agent.service enroll ABCD2345  # cửa sổ 2 (mã demo của seed.py)
dig @127.0.0.1 -p 5353 www.restricted-sim-01.example   # -> 0.0.0.0
```

## 2. Kiểm thử

```bash
# tại thư mục gốc dự án
pip install -r tests/requirements.txt
python -m pytest tests/agent -v          # 89 test: 79 service/tích hợp + 10 Tray của Vinh
```

## 3. Hợp đồng IPC cho Tray UI (Vinh)

Đúng mục 4.2 của đề: **HTTP 127.0.0.1 có token cục bộ**. Địa chỉ + token nằm trong `%ProgramData%\OpenGuardKids\public\ipc.json` = `{"url","host","port","token"}` (Users chỉ đọc). Mỗi request gửi 2 header:

```
Authorization: Bearer <token trong ipc.json>
X-OGK-Role: tray
```
Header `Host` phải là `127.0.0.1` hoặc `localhost` (chống DNS rebinding). Service không trả header CORS, nên trang web trong trình duyệt không gọi được. Có sẵn client Python:

```python
from agent.service.ipc import IpcClient
c = IpcClient.from_info("tray")                  # đọc ipc.json
hello = c.hello()                                # {"agent_version","enrolled","device_id","boot_id","announce"?}
status = c.get("/v1/status")
after = 0
while True:                                      # vòng nhận thông báo (long-polling)
    r = c.wait_notifications(after, wait=25)     # trả NGAY khi có thông báo mới, hoặc sau 25 s
    after = r["last"]
    for n in r["items"]:
        show(n["kind"], n["message"])
```

| Method + đường dẫn | Body | Trả về | Ghi chú |
|---|---|---|---|
| `GET /v1/hello` | — | `{agent_version, enrolled, device_id, boot_id, announce?}` | `announce` chỉ có ở lần Tray đầu tiên sau khi Agent khởi động → hiện thông báo "Agent đang chạy" (NT1) |
| `GET /v1/status` | — | `status` (xem dưới) | Tray tự gọi mỗi vài giây để cập nhật đồng hồ |
| `GET /v1/notifications?after=N&wait=25` | — | `{boot_id, last, items:[{seq, type:"notify", kind, message, …}]}` | **Long-polling, Tray phải gọi liên tục**: đây cũng là "nhịp sống" của Tray. **Tray im lặng > 60 s → service mở lại Tray; 3 lần không được → Agent tự dừng** (F5). `after` lớn hơn `last` (service vừa khởi động lại) → trả lại từ đầu |
| `POST /v1/child-token` | — | `{access_token, expires_at, device_id, server_url, server_cert_sha256}` | Token **child-view chỉ đọc** (12 h); mã ghim công khai giúp Tray kiểm TLS mà không đọc cấu hình bí mật |
| `POST /v1/child-request` | `{kind: "more_time"\|"unblock", subject?}` | `{ok: true}` | Gọi **sau khi** Tray đã `POST /requests` lên server thành công — service ghi sự kiện `unlock_request` (F3) |
| `POST /v1/enroll` | `{code: "ABCD2345"}` | 200 `{enrolled, device_id}` · 400 `invalid_code` · 409 `already_enrolled` · 503 `server_unreachable` | Màn hình ghép đôi lần đầu |
| `POST /v1/uninstall` | `{parent_password}` | 200 `{ok:true}` · 400 `wrong_password` · 429 `locked` (+`retry_after`) · 503 `server_unreachable` | Màn hình gỡ cài đặt |
| `POST /v1/probe` | `{idle_sec, fg_pid}` | `{lock_screen, bye}` | **Chỉ probe** của service (kiểm PID); Tray không dùng |

Lỗi chung: 401 sai token/vai trò, 403 sai `Host` hoặc probe lạ, 404 đường dẫn không có.

**`status`**: `enrolled, device_id, state ("ok"|"grace"|"locked"), lock_reason ("quota"|"schedule"|"parent"), used_sec, quota_sec, remaining_sec (null = không giới hạn), grace_left_sec, schedule_allowed_now, categories {games:{used_sec,budget_sec}}, policy_version, server_online, ws_connected, last_sync, offline_mode, queued_events, trusted_time, child_account_is_admin` (true = tài khoản đang dùng máy là admin, trái F5 → Tray nên nhắc phụ huynh).

**Thông báo trong `items`: `{"seq", "type":"notify", "kind":…, "message":"<câu tiếng Việt cho học sinh tiểu học>", …}`**

| `kind` | Trường thêm | Khi nào |
|---|---|---|
| `warning` | `minutes_left`, `reason` | Còn 10 / 5 / 1 phút (hết quota hoặc hết khung giờ) |
| `grace` | `seconds` (60) | Hết giờ, còn 60 s để lưu bài |
| `locked` / `unlocked` | `reason` | Khóa / mở khóa |
| `blocked_domain` | `subject`, `reason` (blacklist/category/budget/offline), `category`, `set_by`, `policy_version`, `can_report` | NT4: hiện lý do + nút **"Em nghĩ trang này bị chặn nhầm"** (→ `POST /requests {type:"unblock", subject}`) |
| `blocked_app` | `subject`, `reason`, `matched_by` (name/sha256), `set_by`, `policy_version`, `can_report` | NT4: ứng dụng vừa bị đóng và vì sao |
| `time_added` | `seconds` | Phụ huynh cộng 15 phút |
| `category_exhausted` | `category` | Hết ngân sách nhóm (vd trò chơi) |
| `policy_updated` | `version` | Phụ huynh vừa đổi luật |
| `request_decided` | `request` | Phụ huynh trả lời yêu cầu của trẻ (NT3) |
| `clock_tamper` | `seconds` | Đồng hồ máy bị chỉnh |
| `offline` / `unenrolled` | `mode` / `reason` | Mất kết nối quá lâu / máy đã được gỡ khỏi tài khoản phụ huynh |

Cấu hình lệnh mở Tray: `python -m agent.service config --tray-command "\"C:\Program Files\Python311\pythonw.exe\" -m agent.tray"` (mặc định đúng lệnh này).
