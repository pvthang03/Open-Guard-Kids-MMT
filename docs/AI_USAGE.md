# AI_USAGE — Khai báo sử dụng công cụ AI

## 1. Tóm tắt

| Công cụ | Nhà cung cấp | Dùng cho |
|---|---|---|
| Claude Code | Anthropic | Server (phần lõi cùng Claude chat, phần mở rộng), toàn bộ Agent service, công cụ đo M1–M6, script nghiệm thu `tests/live/`, Tray và dashboard (phần mở rộng), báo cáo, video demo |
| OpenAI Codex | OpenAI | Dashboard và Tray UI phần nền, một phần tài liệu (PRIVACY C/D, kịch bản và phụ đề nháp của video) |
| Claude (claude.ai, chat) | Anthropic | Server phần lõi, dùng cùng Claude Code (xem mục 2) |
| Whisper (chạy trên máy bằng `faster-whisper`) | OpenAI | Bóc lời nói của thành viên thành chữ để cắt video và làm phụ đề |

## 2. Thắng — Server (`server/`)

| Hạng mục | Công cụ | Mức độ AI hỗ trợ | Cách kiểm chứng |
|---|---|---|---|
| Server phần lõi: đăng nhập, ghép đôi, heartbeat, WebSocket, sự kiện, policy ký HMAC, THREATMODEL, M5 | Claude (claude.ai) + Claude Code | AI viết mã; Thắng kiểm tra lại và dùng AI để viết, chạy test kiểm chứng | 25 test (S1–S9, unit 01–10) |
| Server phần mở rộng: báo cáo `/reports` + CSV, yêu cầu của trẻ `/requests`, vai trò `child-view`/`admin`, đăng xuất hủy phiên, gỡ cài đặt hợp pháp, lọc nhật ký theo từng trẻ, retention, `gen_env.py` | Claude Code | AI viết mã và test theo yêu cầu, Thắng rà soát | 16 test mới (S10–S15, unit 11–16); chạy uvicorn và gọi API thật; đối chiếu từng mục với đề bài |
| README, PRIVACY (phần A), THREATMODEL T15–T19 | Claude Code | AI soạn nháp, Thắng chỉnh sửa | Đối chiếu với mã nguồn và đề bài |

**Đã kiểm chứng thủ công:**
- Dùng thử dashboard: đăng nhập tài khoản demo và thao tác các màn hình (luật gia đình, lệnh khẩn, duyệt yêu cầu của trẻ,
  nhật ký, quyền riêng tư).
- Trực tiếp theo dõi 26 ca nghiệm thu trên Windows Service thật (mục 5.3): bấm UAC khi cài và gỡ, tự mở khóa máy sau
  các ca khóa màn hình, quan sát màn hình khóa và popup của Tray.

## 3. Hùng — Agent (`agent/service/`, `agent/install.ps1`, `agent/tools/`)

| Hạng mục | Công cụ | Mức độ AI hỗ trợ | Cách kiểm chứng |
|---|---|---|---|
| Toàn bộ `agent/service/`: Windows Service, đếm giờ, đồng hồ tin cậy, App Controller (SHA-256), DNS proxy + codec DNS, netguard (DNS card mạng, tường lửa, chính sách trình duyệt), chế độ ngoại tuyến, WebSocket, IPC, session probe, CLI; `install.ps1` | Claude Code | AI viết mã theo đề bài và hợp đồng API giữa các thành viên; Hùng rà soát | Test tự động: unit + tích hợp với OGK-Server thật (ghép đôi, HMAC, ngoại tuyến + idempotency, WebSocket < 5 s, refresh token, child-view, gỡ hợp pháp); test TLS thật cho ghim chứng chỉ; pyflakes sạch. Sau khi đối chiếu đề: chuyển IPC sang HTTP 127.0.0.1, DPAPI phạm vi máy, kiểm tài khoản trẻ không phải admin, bỏ DNS dự phòng công cộng |
| Bảng phân loại 253 mục / 6 nhóm, bộ 60 tên miền kiểm thử | Claude Code | AI soạn danh sách; chỉ dùng miền công khai và miền mô phỏng `.example`/`.test` | `test_classification_table…`, `test_testset_acceptance…`, `test_simulated_blocked_domains_are_neutral` |
| THREATMODEL §4, PRIVACY phần B, nội dung M1, M2, M3, M4 (Agent), M6 trong `BaoCaoKyThuatMang.pdf` | Claude Code | AI soạn từ mã nguồn; số đo lấy từ công cụ đo (mục 5) | Đối chiếu với mã nguồn, test và tệp kết quả |

**Đã kiểm chứng trên Windows 11 thật:** xem mục 5.2 (gọi Win32 thật, đo M1/M3/M4/M5/M6) và mục 5.3 (cài service thật,
26/26 ca nghiệm thu).

## 4. Vinh — Dashboard + Tray UI (`dashboard/`, `agent/tray/`, `demo/`)

| Hạng mục | Công cụ | Mức độ AI hỗ trợ | Cách kiểm chứng |
|---|---|---|---|
| `dashboard/` (HTML/CSS/ES modules), `server/routers/dashboard.py` | OpenAI Codex | AI hiện thực theo phân công của Vinh và hợp đồng API; Vinh đọc lại và giải thích | Unit test JS, test API/static, kịch bản Chromium với server + DB demo thật; ảnh desktop 1440 px / điện thoại 390 px; kiểm không tràn ngang, chống chèn HTML, đăng xuất hủy phiên |
| `agent/tray/` (controller, Tkinter + pystray), IPC thêm `server_cert_sha256` công khai | OpenAI Codex | AI viết controller, giao diện và test; không đụng logic thực thi luật của service | 10 unit test Tray + kịch bản tích hợp I7 (Tray đọc child-view qua IPC, gửi yêu cầu lên server thật) |
| PRIVACY phần C/D, kịch bản và phụ đề nháp của video | OpenAI Codex | AI soạn từ mã nguồn | Đối chiếu API/IPC; ghi rõ giới hạn xóa dữ liệu ngoại tuyến, audit, quyền child-view |

Kết quả kiểm thử phần nền: `tests/results/VINH_RESULTS.md`. Tray chạy thật, video và phần mở rộng của dashboard: mục 5.

## 5. Phần mở rộng và kiểm chứng chung

Người chạy công cụ và rà soát: Thắng và Hùng. Tất cả hạng mục dưới đây dùng **Claude Code**.

### 5.1. Tính năng và sửa lỗi

| Hạng mục | Mức độ AI hỗ trợ | Cách kiểm chứng |
|---|---|---|
| Server: phiên dashboard bằng cookie HttpOnly + CSRF (`core/session.py`, `/auth/session`), TOTP 2 bước (`core/totp.py`, migration 0002), nhiệm vụ thưởng giờ (`routers/tasks.py`, migration 0003), lệnh `PAUSE_2H`/`RESUME_CONTROL`, xóa tài khoản, hạn lưu AuditLog 12 tháng, `gen_cert.py` | AI viết mã + test theo đề (F1, F4, F5) | Test S16–S19, S17b (vector chuẩn RFC 6238 phụ lục B); test migration khớp `models.py`; chạy uvicorn TLS thật, so mã ghim |
| Agent: tạm nghỉ 2 giờ, nhắc nghỉ mắt 20-20-20, thông báo thưởng nhiệm vụ; tách `agent.py` thành các mixin; `tests/agent/conftest.py` giả lập ACL và khóa phiên để test không đụng phiên Windows thật | AI viết mã + test; tách module giữ nguyên thân hàm | Test agent pass trên Windows 11 không quyền admin; pyflakes sạch; chạy 3 lần liên tiếp để chắc không chập chờn |
| Tray: tab "Nhiệm vụ của em", nút "Em đã làm xong nhiệm vụ", trạng thái tạm nghỉ | AI viết mã | `test_tray.py` + I7; đã mở cửa sổ thật (mục 5.2) |
| Dashboard: cookie + CSRF, ô mã 2 bước, thẻ bảo mật / xóa tài khoản / nhiệm vụ, nút tạm nghỉ, ô nghỉ mắt; tách `app.mjs` thành `app` · `session` · `views` · `core` | AI viết mã | 9 unit JS + 14 kịch bản Chrome thật (cờ cookie, CSRF 403, tải lại trang, TOTP, xóa tài khoản); so ảnh trước/sau khi tách |

### 5.2. Công cụ đo và chạy thật không cần quyền admin

| Hạng mục | Mức độ AI hỗ trợ | Cách kiểm chứng |
|---|---|---|
| `agent/tools/`: `agent_sandbox.py`, `_harness.py`, `bench_local.py` (M4), `bypass_tests.py` (M3), `dns_dump.py` (M1), `fault_tests.py` (M5), `clock_tests.py` (M6), `win32_checks.py` | AI viết công cụ; **số đo do công cụ chạy thật** | Kết quả gốc: `tests/results/M1_dns_dump.md`, `M3_mot_may.md`, `M4_mot_may.md` + `m4_raw/`, `M5_mot_may.md` + `m5_raw/`, `M6_mot_may.md`, `win32_checks.md` |
| Kiểm Win32 thật: DPAPI phạm vi máy, phiên console, MachineGuid + fingerprint, probe (`GetLastInputInfo`, `GetForegroundWindow`), `harden_dir` (tài khoản thường bị từ chối ghi), đọc DNS card mạng | AI viết script kiểm | `tests/results/win32_checks.md`; `session_user_is_admin` cần quyền SYSTEM nên kiểm ở mục 5.3 |
| Sửa 2 điểm chậm do phép đo M5 lộ ra: đồng bộ ngay khi WebSocket nối lại (`ws_client.py`), thử lại nhanh dần khi mất mạng (`sync.py`) | AI viết mã | Đo lại M5: đồng bộ sau khi server sống lại 58 s → 1,0 s |
| `agent/tools/tray_showcase.py`: chạy Tray thật, chụp 14 ảnh (tab "Hôm nay của em" dùng số liệu mẫu trong ngày ghi vào DB của server tạm); sửa Tray nhận biết DPI | AI viết công cụ + sửa mã | 14 ảnh trong `tests/results/tray/`; thông báo tới Tray < 1 s |
| Video `demo/video.mp4` (≈ 5 phút, phụ đề in vào hình): ba thành viên tự thuyết minh trước camera, ghép với thao tác quay từ hệ thống chạy thật | AI soạn lời thoại, viết script điều khiển máy để quay thao tác, cắt bỏ các lần đọc hỏng, khử ồn, cân âm lượng, ghép hình và làm phụ đề (bóc lời bằng Whisper). Hình và giọng nói là của thành viên, không dùng giọng tổng hợp; thông tin cá nhân của người khác lọt vào nền được che | Thao tác quay với server thật, Agent chế độ sandbox và Tray thật; ảnh Chrome bị chặn và Wireshark lấy từ lần nghiệm thu với service thật; trên hình ghi rõ nguồn từng cảnh. Bóc lại lời từ video thành phẩm để so với phụ đề; số đo nói trong video lấy từ `tests/results/` |

### 5.3. Nghiệm thu với Windows Service thật (có quyền admin)

| Hạng mục | Mức độ AI hỗ trợ | Cách kiểm chứng |
|---|---|---|
| `tests/live/`: cài service, 26 ca nghiệm thu, khóa máy thật, tài khoản Windows thường tạo tạm, ghi gói bằng `pktmon` + Wireshark, `Set-Date` −3 giờ, gỡ hợp pháp và kiểm máy về nguyên trạng | AI viết script và chạy trên máy nhóm; thành viên bấm UAC và tự mở khóa máy | **26/26 ca đạt**; log, JSON, `.pcapng`, ảnh trong `tests/results/live/` (log đã che tên máy) |
| Sửa 4 lỗi chỉ lộ khi chạy thật: luật tường lửa DNS IPv6 không được tạo (`netguard.IPV6_ALL`); lùi giờ làm Agent tự bỏ ghép đôi (`api.py`, `security.py`, `auth.py`: refresh trả `device_revoked` khi thu hồi thật); sai mật khẩu gỡ bị đếm hai lần (`api.py`); ghép đôi lại thiếu `on_connected` (`agent_network.py`); `install.ps1 -Python` | AI viết mã + test | Test mới fail trên mã cũ, pass trên mã mới (`test_netguard.py`, S7b, I5b, I6); chạy lại ca 7 và 21 trên service thật sau khi sửa |
| Điền số đo thật vào M1, M3, M4, M6 và `BaoCao.docx` | AI điền từ tệp kết quả | Mỗi số dẫn về `tests/results/live/`; ô không thử được ghi "chưa thử" kèm lý do |
