# THREATMODEL — OGK-Server (OpenGuard Kids)

## 1. Tài sản cần bảo vệ
| Tài sản | Vì sao quan trọng |
|---|---|
| Siêu dữ liệu sử dụng của trẻ (app, tên miền, thời lượng) | Dữ liệu cá nhân của trẻ em (Nghị định 13/2023) |
| Mật khẩu phụ huynh, JWT, refresh token, `device_secret` | Chiếm được là điều khiển được máy của trẻ |
| Policy (luật) và chữ ký toàn vẹn | Sửa policy = vô hiệu hóa/lạm dụng hệ thống |
| Nhật ký kiểm toán | Bằng chứng minh bạch với trẻ và phụ huynh |

## 2. Bảng STRIDE (19 mối đe dọa)

| # | STRIDE | Mối đe dọa | Biện pháp trong mã nguồn | TT |
|---|---|---|---|---|
| T1 | **S**poofing | Kẻ lạ đoán mật khẩu phụ huynh (brute-force/credential stuffing) | Argon2id; tối thiểu 10 ký tự; khóa 15 phút sau 5 lần sai; rate limit theo IP; thông điệp lỗi chung + hash giả để cân bằng thời gian (không dò được email) — `routers/auth.py` | ✅ |
| T2 | **S**poofing | Giả mạo Agent bằng cách đoán mã ghép đôi | Mã 8 ký tự/31 ký tự ≈ 8,5×10¹¹ tổ hợp, hạn 10 phút, dùng 1 lần (UPDATE nguyên tử), rate limit enroll, lỗi chung cho sai/hết hạn/đã dùng | ✅ |
| T3 | **S**poofing | Dùng token bị đánh cắp / refresh token cũ | Access 15 phút; refresh xoay vòng, chỉ lưu SHA-256; `typ` claim chặn dùng nhầm loại; `alg` cố định chặn `alg=none`; thu hồi thiết bị có hiệu lực **tức thì** (kiểm `is_active` mỗi request) | ✅ |
| T4 | **T**ampering | Sửa policy trên đường truyền hoặc sửa thẳng file SQLite để nới luật | HMAC-SHA256 hai lớp: (a) khóa server ký lúc lưu — server kiểm trước khi phát; (b) khóa riêng từng thiết bị ký gửi Agent. Agent từ chối policy sai chữ ký. TLS 1.2+ | ✅ |
| T5 | **T**ampering | **Kẻ tấn công IDOR**: đổi `device_id`/`child_id` trong URL/body để đọc/ghi dữ liệu nhà khác | Danh tính lấy từ claim `sub` của token, không từ body; mọi truy vấn JOIN `Child.parent_id = <token>`; sai quyền trả 404 như không tồn tại; heartbeat/events/WS đối chiếu device_id — `core/deps.py`, test S2, S8b | ✅ |
| T6 | **T**ampering | Agent gửi sự kiện giả/trùng để bóp méo báo cáo | `device_id`/`child_id` lấy từ token; `UNIQUE(device_id, idempotency_key)`; schema chỉ nhận 9 loại sự kiện; `policy_id` bị bỏ nếu không thuộc phụ huynh | ✅ |
| T7 | **R**epudiation | Phụ huynh (hoặc kẻ chiếm tài khoản) chối đã đổi luật | `AuditLog` ghi ai/lúc nào/IP/giá trị cũ–mới **cùng transaction** với thay đổi; ghi cả login, lockout, tạo mã, gỡ máy, xóa dữ liệu | ✅ |
| T8 | **I**nformation disclosure | Lộ DB → lộ bí mật thiết bị, token, mật khẩu | `device_secret` mã hóa AES-256-GCM (AAD gắn theo dòng); refresh token chỉ lưu hash; mật khẩu Argon2id; khóa lấy từ biến môi trường, `prod` thiếu khóa là không chạy | ✅ |
| T9 | **I**nformation disclosure | Thu thập quá mức dữ liệu của trẻ | Schema từ chối URL đầy đủ/đường dẫn/query trong `subject`; không có trường tiêu đề cửa sổ, phím gõ, ảnh; retention 90 ngày tự động; nút xóa toàn bộ dữ liệu + lệnh `WIPE_LOCAL_DATA` | ✅ |
| T10 | **I**nformation disclosure | Token WebSocket nằm trên query string lọt vào log | Hỗ trợ header `Authorization`; token sống 15 phút; khuyến nghị cấu hình proxy không log query string | ⚠️ |
| T11 | **D**enial of service | Làm cạn CPU bằng đăng nhập/enroll dồn dập; khóa tài khoản phụ huynh có chủ đích | Giới hạn mật khẩu ≤128 ký tự, rate limit IP, lô sự kiện ≤500, tin WS ≤8 KB. **Rủi ro còn lại:** kẻ phá có thể cố ý nhập sai để khóa phụ huynh 15 phút (đánh đổi của cơ chế khóa) | ⚠️ |
| T12 | **D**enial of service | Server sập → máy trẻ bị khóa/không kiểm soát | Agent áp policy từ bộ đệm, đệm sự kiện, gửi lại an toàn nhờ idempotency; hành vi sau N ngày do `policy.offline` quyết định (xem `M5_KhaNangChiuLoi.md`) | ⚠️ |
| T13 | **E**levation of privilege | **Chính trẻ là kẻ tấn công**: dùng token của máy mình gọi API phụ huynh, đoán mã ghép đôi, hoặc đọc `device_secret` để tự ký policy "nới luật" | Token thiết bị bị 403 ở mọi API phụ huynh; mã ghép đôi không đoán được (T2); `device_secret` riêng từng máy nên lấy được cũng chỉ giả mạo policy **của máy đó** — và chỉ có hiệu lực nếu kẻ đó chặn được kênh TLS tới server hoặc ghi đè bộ đệm cục bộ. Phần bảo vệ bộ đệm (ACL SYSTEM, DPAPI) thuộc Agent. Trẻ cũng **không sửa được nhật ký**: chỉ có quyền đọc. Tray UI chỉ giữ token `child-view` (xem T16) | ⚠️ |
| T14 | **E**oP / lạm dụng | **Sản phẩm bị dùng làm stalkerware theo dõi người lớn** | Không có chế độ ẩn; chỉ thu siêu dữ liệu; mọi thay đổi luật hiển thị cho người bị quản lý (`GET /audit/device/{id}`); việc ghép đôi bắt buộc có thao tác trên chính máy đó (nhập mã) và được ghi `device.enroll`; Agent tự dừng nếu không hiển thị được biểu tượng; tài liệu nêu rõ phạm vi hợp pháp (chỉ cha mẹ/người giám hộ với trẻ vị thành niên) | ⚠️ |
| T15 | **D**enial of service | **Chính trẻ là kẻ tấn công**: "spam" nút *Xin thêm giờ* để làm phiền/làm phụ huynh mất cảnh giác | Tối đa 5 yêu cầu đang chờ / thiết bị, 20 yêu cầu/giờ (429); lời nhắn ≤ 200 ký tự; mọi yêu cầu ghi `request.create` — `routers/requests.py`, test S10c | ✅ |
| T16 | **E**levation of privilege | Trẻ đọc bộ nhớ của Tray UI (chạy quyền user) để lấy token rồi giả làm Agent: gửi heartbeat quota = 0, ACK bỏ lệnh khóa, gửi sự kiện giả | Tray UI chỉ nhận token vai trò `child-view` **chỉ đọc**: bị 403 ở heartbeat/events/ack/child-view-token; token Agent đầy đủ chỉ nằm trong service SYSTEM (DPAPI). Gỡ thiết bị → token child-view chết ngay — test S12 | ✅ |
| T17 | **E**levation of privilege | Trẻ dò mật khẩu phụ huynh qua màn hình gỡ cài đặt trên chính máy mình | `POST /devices/self/uninstall` dùng **chung bộ đếm khóa 15 phút** với đăng nhập + rate limit IP; mỗi lần sai ghi `device.uninstall_failed` — `services/accounts.py`, test S14b | ✅ |
| T18 | **T**ampering | CSV/Formula injection: Agent bị chiếm gửi `subject` dạng `=HYPERLINK(...)`, phụ huynh mở file CSV bằng Excel | Ô bắt đầu bằng `= + - @ 	 
` được thêm tiền tố `'`; mỗi lần xuất ghi `report.export` — `services/reports.py`, test S11, unit 11 | ✅ |
| T19 | **I**nformation disclosure | Anh/chị/em cùng nhà xem luật, lệnh khóa máy, yêu cầu của nhau qua màn hình minh bạch | Nhật ký phía trẻ lọc theo `child_id`/`device_id` của chính trẻ (policy chung vẫn hiện); admin không có API đọc dữ liệu gia đình khác — test S15, S12b | ✅ |

**Giới hạn thừa nhận:** server không thể xác minh người tạo tài khoản có thật là cha mẹ (không có xác thực danh tính); kẻ có quyền Administrator trên máy trẻ có thể gỡ Agent — thiết kế *không* chống gỡ kiểu mã độc (đúng danh mục cấm), bù lại server nhận ra thiết bị mất heartbeat (`last_seen_at`) và phụ huynh được thấy trên dashboard.

## 3. Checklist OWASP ASVS (các mục liên quan server)
| ASVS | Yêu cầu | Trạng thái |
|---|---|---|
| V2.1 | Mật khẩu ≥ 10 ký tự, băm bằng thuật toán chuyên dụng (Argon2id) | ✅ |
| V2.2 | Chống brute-force: khóa tạm + giới hạn tần suất | ✅ |
| V2.5 | Không lộ tài khoản tồn tại qua thông điệp/thời gian phản hồi (đăng nhập) | ✅ (đăng ký vẫn trả 409 khi trùng email — chấp nhận) |
| V3 | Quản lý phiên: token ngắn hạn, phân biệt access/refresh, thu hồi, đăng xuất hủy phiên phía server | ✅ JWT phụ huynh 60 phút + `session_version` (đăng xuất/hạ quyền có hiệu lực tức thì — test S13, S12b). Dashboard dùng cookie HttpOnly + SameSite=Lax hạn 12 giờ, thao tác ghi phải kèm CSRF token (test S16) |
| V4.1/4.2 | Kiểm soát truy cập tại tầng truy vấn, chống IDOR; 4 vai trò parent/admin/device/child-view | ✅ |
| V5.1 | Validate đầu vào bằng schema (kiểu, độ dài, mẫu) | ✅ |
| V6.2 | Mã hóa dữ liệu nhạy cảm AES-GCM, khóa ngoài mã nguồn | ✅ |
| V7.1 | Ghi log bảo mật không chứa bí mật (không ghi mã ghép đôi, mật khẩu, token) | ✅ |
| V8 | Tối thiểu dữ liệu, thời hạn lưu, quyền xóa | ✅ |
| V9 | TLS cho mọi kênh | ⚠️ cấu hình khi triển khai (`uvicorn --ssl-*`); *certificate pinning* do Agent thực hiện |
| V13 | API: giới hạn kích thước lô, loại nội dung | ✅ |
| V5.3 | Mã hóa đầu ra theo ngữ cảnh (CSV export) | ✅ |
| V14 | Cấu hình: CORS mặc định tắt, header `nosniff`, `no-store` | ✅ |

## 4. Mối đe dọa phía Agent (Windows) — *Hùng*

Phạm vi: `agent/service/` (Windows Service LocalSystem, DNS proxy, App Controller, bộ đệm, IPC). Đường dẫn tính từ `agent/service/`. Kẻ tấn công chính được giả định là **chính trẻ** dùng tài khoản Windows thường; phân tích đường vòng mạng chi tiết ở mục M3 của [BaoCaoKyThuatMang.pdf](BaoCaoKyThuatMang.pdf).

| # | STRIDE | Mối đe dọa | Biện pháp trong mã nguồn | TT |
|---|---|---|---|---|
| A1 | **S**poofing | Server giả (MITM trên Wi-Fi, trẻ cài CA giả) gửi policy "nới luật" hoặc nhận token của Agent | TLS 1.2+ **ghim chứng chỉ** SHA-256; kiểm ghim **trước khi** gửi byte nào của request, dùng chung cho HTTPS và WebSocket — `api.py::open_socket`, `verify_pin` | ✅ |
| A2 | **T**ampering | **Trẻ là kẻ tấn công:** sửa policy trong bộ đệm `agent.db` (nới quota, xóa blacklist) | Thư mục dữ liệu ACL chỉ SYSTEM + Administrators (`winsys.harden_dir`); policy đệm được **kiểm lại HMAC** mỗi lần nạp, sai thì dùng mặc định chờ server — `agent.py::_load_cached_policy`, test `test_tampered_policy_rejected` | ✅ |
| A3 | **T**ampering | **Trẻ là kẻ tấn công:** chỉnh đồng hồ Windows để lọt khung giờ / reset quota | Đồng hồ tin cậy (monotonic + `server_time`), múi giờ cố định UTC+7, sự kiện `clock_tamper` — `clock.py`, M6, test `test_rollback_3h_…` | ✅ |
| A4 | **T**ampering | **Trẻ là kẻ tấn công:** đổi tên tệp game để né danh sách chặn; đặt tên game trùng tên ứng dụng được phép | Nhận diện bằng SHA-256; ở chế độ whitelist, mục có mã băm **bắt buộc** khớp mã băm — `apps.py::violation`, test `test_renamed_executable_detected_by_sha256`, `test_whitelist_mode_requires_hash…` | ✅ |
| A5 | **T**ampering | **Trẻ là kẻ tấn công:** tự viết chương trình kết nối IPC, báo "đang rảnh" để không bị tính giờ; hoặc trang web độc gọi IPC qua trình duyệt | IPC là HTTP chỉ nghe 127.0.0.1 + token cục bộ; kiểm header `Host` (chống DNS rebinding), không trả CORS; báo cáo thời gian rảnh chỉ nhận từ **đúng PID probe do service mở** (tra PID của kết nối) — `ipc.py::peer_pid`, `agent.py::_verify_probe`; IPC không cấp thêm quyền nào ngoài token `child-view` chỉ đọc | ✅ |
| A6 | **R**epudiation | Trẻ/người lớn gỡ Agent rồi chối | Gỡ hợp pháp bắt buộc mật khẩu phụ huynh, server ghi `device.uninstall` / `device.uninstall_failed` (cả hai bên xem được); gỡ "lậu" bằng quyền admin → server thấy mất heartbeat — `__main__.py::cmd_uninstall`, test I6 | ✅ |
| A7 | **I**nformation disclosure | Lộ `device_secret` / refresh token từ ổ đĩa | DPAPI phạm vi máy (DOCUMENT §5.1) + ACL thư mục chỉ SYSTEM/Administrators (tài khoản trẻ không đọc được bản mã); log không ghi bí mật; CLI không bao giờ cầm bí mật (mọi thao tác qua IPC vào service) — `winsys.protect`, `store.save_secrets` | ✅ |
| A8 | **I**nformation disclosure | Agent thu quá mức (URL, tiêu đề cửa sổ, phím gõ) | Probe chỉ gửi **2 số** (giây rảnh, PID tiền cảnh), không đọc tiêu đề; sự kiện chỉ tên miền cấp hai, bỏ miền hạ tầng, gộp 10 phút; **không ghi gì trước khi ghép đôi**; `WIPE_LOCAL_DATA` xóa bộ đệm — `probe.py`, `events.py`, test `test_nothing_recorded_before_enrollment` | ✅ |
| A9 | **D**enial of service | **Trẻ là kẻ tấn công:** kết thúc service / tắt Tray, probe | Tài khoản thường không kết thúc được tiến trình SYSTEM; Recovery Options SCM khởi động lại sau 5 s; quota lưu mỗi 15 s; Tray/probe bị tắt thì service mở lại, thiếu probe thì **vẫn tính giờ** | ✅ |
| A10 | **D**enial of service | Gói DNS độc (con trỏ nén vòng lặp, gói cụt) làm treo proxy; phản hồi DNS giả mạo | Giới hạn 32 lần nhảy con trỏ, kiểm độ dài từng trường; chỉ nhận phản hồi upstream khớp ID + câu hỏi, socket mới cổng ngẫu nhiên — `dnswire.py`, test `test_malicious_pointer_loop_rejected`, `test_proxy_rejects_spoofed_upstream…` | ✅ |
| A11 | **E**levation of privilege | Trẻ sửa mã Python mà service SYSTEM sẽ chạy → chiếm quyền SYSTEM; hoặc trẻ dùng tài khoản Administrators | `install.ps1` cài mã vào `C:\Program Files\OpenGuardKids` với ACL Users chỉ đọc + chạy; tiến trình trong phiên của trẻ (Tray, probe) chạy **bằng quyền của trẻ** (`CreateProcessAsUser`), không thừa hưởng SYSTEM. Agent kiểm mỗi 60 s tài khoản đang dùng máy có thuộc Administrators không (`winsys.session_user_is_admin`) → log + `status.child_account_is_admin` để phụ huynh sửa (F5) | ✅ |
| A12 | **E**oP / lạm dụng | **Stalkerware:** dùng Agent theo dõi người lớn một cách bí mật | Không có chế độ ẩn: Tray bị tắt → mở lại; 3 lần không hiển thị được biểu tượng → **Agent tự dừng** và trả mạng về nguyên trạng (`agent.py::_watch_tray`); Tray báo "đang chạy" khi khởi động (NT1); ghép đôi bắt buộc nhập mã trên chính máy đó; mọi chặn đều hiện lý do; người dùng máy xem được nhật ký luật | ✅ |
| A13 | **D**enial of service | Agent sập để lại máy không có DNS | Dừng có chủ đích → trả DNS/tường lửa/chính sách trình duyệt về nguyên trạng (lưu cả kiểu DHCP/tĩnh). Chết đột ngột → DNS vẫn 127.0.0.1 tới khi SCM chạy lại (≈ 5 s, fail-closed ngắn có chủ đích, xem M5) | ⚠️ |
| A14 | **I**nformation disclosure | Bypass bằng VPN / truy cập IP trực tiếp | Không chặn được hoàn toàn bằng DNS — chấp nhận rủi ro có lý do (M2, M3 mục 4–5) | 📝 |

