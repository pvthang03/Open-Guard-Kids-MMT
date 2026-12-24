# OGK-Server — FastAPI Backend của OpenGuard Kids

> Phụ trách: **Thắng** · Phiên bản 1.1.0 · Python 3.11+ · FastAPI + SQLAlchemy 2 + SQLite (WAL)

Trung tâm điều phối của hệ thống: ghép đôi thiết bị, cấp token, đồng bộ policy (heartbeat 60 s), nhận sự kiện theo lô (idempotent), đẩy lệnh khẩn qua WebSocket (< 5 s), tổng hợp báo cáo, xử lý yêu cầu của trẻ, nhật ký kiểm toán.

Danh sách API ở mục 3 bên dưới; chi tiết từng tham số xem Swagger UI tại `http://localhost:8000/docs` khi server đang chạy.

## 1. Cài đặt (≈ 5 phút)

```bash
# tại thư mục gốc dự án
python -m venv .venv
.venv\Scripts\activate                # Linux/macOS: source .venv/bin/activate
pip install -r tests/requirements.txt  # chỉ chạy server: pip install -r server/requirements.txt
cd server
python gen_env.py                     # tự sinh .env với 3 khóa ngẫu nhiên (JWT, HMAC, AES-256)
python seed.py --reset                # tạo CSDL qua migration + dữ liệu mẫu
uvicorn main:app --port 8000          # Dashboard: http://localhost:8000/ · Swagger: /docs
cd ..
python -m pytest tests/server -q      # 45 test (tests/server/)
```

**Migration (Alembic, thư mục `migrations/`):** server tự chạy `alembic upgrade head` khi khởi động, nên DB cũ được nâng cấp chứ không phải xóa. Sau khi sửa `models.py`, trong thư mục `server/` chạy `alembic revision --autogenerate -m "mô tả"` rồi kiểm lại file sinh ra. Test `tests/server/test_migrations.py` sẽ đỏ nếu quên bước này.

| Tài khoản demo | Mật khẩu | Vai trò |
|---|---|---|
| `demo@example.com` | `DemoPass#2026` | phụ huynh (2 con, 2 máy đã ghép, 7 ngày dữ liệu, 2 yêu cầu của trẻ) |
| `admin@example.com` | `AdminPass#2026` | admin (chỉ thấy số liệu tổng hợp) |

Mã ghép đôi demo: `ABCD2345` (hết hạn 10 phút sau khi chạy seed).

Dashboard do Vinh hiện thực nằm tại **http://localhost:8000/**, được phục vụ cùng origin;
không cần CORS hoặc frontend server riêng. Hướng dẫn: [../dashboard/README.md](../dashboard/README.md).

**Chạy thật với TLS 1.2+** (CA tự ký được phép trong lab):

```powershell
python gen_cert.py                      # tạo cert.pem + key.pem (tự lấy IP LAN), in mã ghim + lệnh cho Agent
$env:OGK_ENV = "prod"                   # bắt buộc đủ khóa; cookie phiên luôn có cờ Secure
uvicorn main:app --host 0.0.0.0 --port 8443 --ssl-keyfile key.pem --ssl-certfile cert.pem --workers 1
```

- `gen_cert.py` dùng thư viện `cryptography` nên không cần `openssl` (Windows không có sẵn). Thêm IP / tên máy
  bằng `--ip 192.168.1.10 --dns ogk-server`. Đã thử: server phục vụ **TLS 1.3**, mã ghim khớp đúng mã script in ra.
- Trên máy trẻ dán đúng lệnh script in: `python -m agent.service config --server https://<IP>:8443 --pin <sha256>`.
- Chạy **1 worker**, vì danh sách WebSocket và rate limit nằm trong RAM.
- Với `OGK_ENV=prod`, server từ chối khởi động nếu thiếu khóa.
- `key.pem` là bí mật: không chia sẻ, không đưa vào bài nộp; xóa sau buổi nghiệm thu.

## 2. Cấu trúc mã nguồn

```
main.py              khởi tạo FastAPI, mount router, header bảo mật, tác vụ nền retention 90 ngày
database.py          SQLite + WAL + foreign_keys + busy_timeout
models.py            Parent, Child, Device, Policy, Event, Command, ChildRequest, AuditLog
schemas.py           Pydantic: validate kiểu/độ dài/mẫu, chặn URL trong subject (NT2)
seed.py · gen_env.py dữ liệu mẫu · sinh khóa
alembic.ini          cấu hình Alembic (chỉ ASCII: Windows đọc file này bằng code page cp1258)
migrations/          env.py + versions/0001_initial_schema.py (8 bảng)
core/
  config.py          đọc biến môi trường/.env, KHÔNG hardcode khóa
  security.py        Argon2id · JWT access/refresh/child-view · AES-256-GCM · HMAC-SHA256
  deps.py            xác thực + phân quyền 4 vai trò + chống IDOR
  constants.py       loại sự kiện/lệnh/yêu cầu, danh sách miễn chặn NT6
  ratelimit.py       sliding-window theo IP
  clock.py           UTC naive + xuất ISO 'Z'
services/            policy · devices · commands · events · reports · requests · accounts · audit · retention · ws_manager
routers/             auth · device (Agent) · parent (Dashboard) · reports · requests · admin · websocket
../tests/server/     test_security.py, test_units.py (unit) · test_api.py, test_features.py, test_dashboard.py,
                     test_migrations.py (tích hợp). Test nằm trong /tests theo mục 8 của đề
```

## 3. Tóm tắt API (chi tiết từng tham số: Swagger UI `/docs`)

| Nhóm | Endpoint | Vai trò |
|---|---|---|
| Xác thực | `POST /auth/parent/register` · `/auth/parent/login` · `/auth/parent/logout` | công khai / parent |
| Ghép đôi & token | `POST /auth/enroll` · `/auth/refresh` · `/auth/child-view-token` | Agent |
| Đồng bộ | `POST /heartbeat` · `GET /policy/{device_id}` · `POST /events` · `POST /commands/ack` · `WS /ws/device/{id}` | Agent |
| Gỡ cài đặt | `POST /devices/self/uninstall` | Agent + mật khẩu phụ huynh |
| Con & thiết bị | `POST/GET /children` · `DELETE /children/{id}/events` · `POST /devices/enrollment-codes` · `GET /devices` · `DELETE /devices/{id}` | parent |
| Luật & lệnh | `PUT /policies` · `GET /policies/current` · `POST /devices/{id}/commands` | parent |
| Báo cáo | `GET /reports/children/{id}` · `GET /reports/children/{id}/export.csv` · `GET /devices/{id}/events` | parent |
| Phía trẻ (NT3/NT5) | `POST /requests` · `GET /requests/device/{id}` · `GET /reports/device/{id}` · `GET /audit/device/{id}` | device / child-view |
| Duyệt yêu cầu | `GET /requests` · `POST /requests/{id}/decision` | parent |
| Nhật ký | `GET /audit` | parent |
| Vận hành | `GET /admin/overview` · `POST /admin/retention/run` · `GET /health` | admin / công khai |

Truy cập tài nguyên của người khác luôn trả **404** chứ không phải 403, để không lộ việc tài nguyên đó có tồn tại.

## 4. Quyết định thiết kế chính (chuẩn bị vấn đáp)

1. **Hai lớp HMAC cho policy.** Khóa server phát hiện việc sửa thẳng DB. Khóa riêng của từng thiết bị dùng để Agent xác thực policy, nên lộ một máy cũng không giả được policy cho máy khác.
2. **Mã ghép đôi dùng một lần** nhờ `UPDATE … WHERE is_active = 0` nguyên tử, kiểm hạn ngay trong SQL. Mọi lỗi trả cùng một thông điệp.
3. **Lệnh = hàng đợi DB + đẩy qua WS**, có ACK và TTL 10 phút. Ngữ nghĩa "ít nhất một lần", Agent khử trùng theo `id`.
4. **Idempotency theo cặp (device_id, key)**: gửi lại lô bao nhiêu lần cũng không đếm đôi.
5. **Chống IDOR ở tầng truy vấn** (`JOIN … parent_id = <token>`). Danh tính luôn lấy từ token, không lấy từ body.
6. **4 vai trò**: `parent`, `admin`, `device`, `child-view`. Tray UI chỉ giữ token *chỉ đọc*, vì nó chạy quyền user và trẻ có thể đọc bộ nhớ của nó.
7. **Đăng xuất hủy phiên phía server** bằng `session_version`, nên không cần bảng blacklist JWT.
8. **NT6 được ép ở server**: không thể chặn Tổng đài 111, cổng Bộ/Sở GD&ĐT. Các miền này luôn nằm trong whitelist, và mỗi gia đình bổ sung trường của con qua `OGK_EXTRA_ALWAYS_ALLOW`.
9. **Báo cáo dùng chung một hàm** cho phụ huynh và trẻ (NT5). Ngày được tính theo giờ Việt Nam (UTC+7).
10. **Gỡ cài đặt dùng chung bộ đếm khóa với đăng nhập**, nên trẻ không dò được mật khẩu qua màn hình gỡ.

## 5. Giới hạn đã biết

- Chỉ chạy 1 worker. Muốn nhiều worker thì cần Redis cho WebSocket pub/sub và rate limit.
- Dashboard dùng phiên cookie `ogk_session` (HttpOnly, SameSite=Lax, Secure khi HTTPS, 12 giờ) + CSRF token `X-CSRF-Token`; Agent, Tray và Swagger dùng Bearer JWT.