# Nghiệm thu với SERVICE THẬT (2026-11-22)

Máy nhóm: Windows 11 Home 24H2 (10.0.26200), Intel Core 7 240H, Wi-Fi, DNS gốc là router 192.168.88.1. OGK-Agent cài
bằng `agent/install.ps1` (PowerShell admin, Python 3.12 "for all users"), chạy dưới **LocalSystem**. Server thật có TLS
(`gen_cert.py`, ghim SHA-256) ở `https://127.0.0.1:8443` trên cùng máy. Tài khoản Windows đang dùng là **Administrators**
(máy cá nhân), nên Agent báo `child_account_is_admin: true`. Phần "tài khoản thường" được thử bằng tài khoản tạm
`ogk-be-na`, tạo rồi xóa trong lúc chạy.

Script: [`tests/live/`](../../live/README.md). Sau khi chạy xong, máy đã được gỡ hợp pháp và **trả về nguyên trạng**
(`admin_logs/4_ca21_go_cai_dat.log`): không còn service, thư mục cài, luật tường lửa OGK-* hay chính sách DoH, DNS về
DHCP, tài khoản tạm đã xóa, đồng hồ lệch +0,019 s so với time.windows.com.

## 26 ca nghiệm thu (theo tiêu chí của đề)

| # | Yêu cầu | Kết quả đo | KQ |
|---|---|---|---|
| 1 | NT1 | Service (SYSTEM, phiên 0) tự mở Tray + probe trong phiên người dùng (`pythonw -m agent.tray`, phiên 1) | ✅ |
| 2 | F1 quota | Hết giờ: thông báo ân hạn; **ân hạn thực tế 60,6 s** rồi khóa (`LockWorkStation`) | ✅ |
| 3 | F1 cảnh báo | Cảnh báo 10 / 5 / 1 phút đến ở giây 1639,5 / 1938,7 / 2179,6, khớp quota tới từng giây | ✅ |
| 4 | F1 lịch 7×48 | Tắt khung hiện tại: Agent nhận luật 0,17 s, báo ân hạn 1,1 s, **khóa 62,1 s** (màn hình khóa 62,9 s). Ra khỏi lịch cũng có 60 s ân hạn để lưu bài; đặt `grace_seconds = 0` thì khóa ngay | ✅ |
| 5 | F1 đếm thực | Không thao tác 90 s (đã quá 5 phút rảnh): `used_sec` +0. Win+L 60 s: +0. Có thao tác 60,1 s: +61 | ✅ |
| 6 | F1 sai số | Dùng liên tục 2299,4 s (38 phút): `used_sec` +2299 → **lệch 0,4 s** (đề: ≤ ±30 s/giờ) | ✅ |
| 7 | F1 chỉnh giờ | Lùi giờ 3 giờ: phát hiện `-10800 s`, quota đếm bằng monotonic, không đổi. **Lần đầu lộ lỗi Agent tự bỏ ghép đôi** (xem dưới); sau bản sửa: vẫn ghép đôi, đồng bộ bình thường | ✅ sau sửa |
| 8 | F2 SHA-256 | Luật chặn `sleep.exe` + SHA-256; bản sao đổi tên `game.exe` đang chạy bị kết thúc **1,2 s** sau khi có luật; mở mới `game1–3.exe` bị kết thúc sau 1,07–2,03 s (mã 15); Tray hiện lý do + ai đặt luật | ✅ |
| 9 | F2 DNS | `measure_dns.py accuracy --server 127.0.0.1`: **60/60**, chặn 23/23, dương tính giả giáo dục 0 | ✅ |
| 10 | F2 chặn miền | DNS hệ thống trả 0.0.0.0 cho miền bị chặn + miền con nhiều cấp; thêm `wikipedia.org` có hiệu lực sau 0,17 s; Chrome thật báo `ERR_ADDRESS_INVALID`; Tray hiện lý do + nút "Em nghĩ bị chặn nhầm" | ✅ |
| 11 | F2 SafeSearch | `www.google.com` → `forcesafesearch.google.com`, `www.youtube.com` → `restrict.youtube.com`, `www.bing.com` → `strict.bing.com` | ✅ |
| 12 | F2 DoH | Canary `use-application-dns.net` NXDOMAIN; `dns.google`, `cloudflare-dns.com` NXDOMAIN; chính sách HKLM Chrome/Edge `DnsOverHttpsMode=off`; `curl --doh-url https://1.1.1.1/dns-query` và `8.8.8.8` thất bại (tường lửa chặn 443 tới IP DoH); DoT 853 bị chặn. Chưa thử bằng giao diện Chrome | ✅ |
| 13 | F2 đổi DNS | Hỏi thẳng 8.8.8.8 / 1.1.1.1 cổng 53: hết thời gian (tường lửa). Admin đổi DNS card sang 8.8.8.8: Agent đặt lại 127.0.0.1 sau **54,6 s** (chu kỳ kiểm 60 s) | ✅ |
| 14 | NT3 xin thêm giờ | Phụ huynh đồng ý → máy được +15 phút sau **0,07 s** | ✅ |
| 15 | NT3 chặn nhầm | Đồng ý "bị chặn nhầm" → miền mở sau 0,24 s; audit `request.decide` + `policy.update` | ✅ |
| 16 | F4 Khóa ngay | Màn hình khóa sau **1,9 s** (đề: < 5 s) | ✅ |
| 17 | NT5 minh bạch | Góc của em: báo cáo, luật, nhật ký, lời nhắn, nhiệm vụ; không có địa chỉ IP | ✅ |
| 18 | F3 xóa dữ liệu | Xóa 82 sự kiện; `queued_events` = 0 | ✅ |
| 19 | F5 tài khoản trẻ | Tài khoản thường bị từ chối **9/9** thao tác: dừng/tắt service, kill `pythonservice.exe`, đọc/ghi `agent.json`, ghi thư mục cài, xóa luật tường lửa, đổi DNS, bật DoH qua HKLM, gỡ service. Tài khoản admin: Agent cảnh báo trong log + `status` | ✅ |
| 20 | F5 chống lạm dụng | (a) Kill Tray: service mở lại sau **83,8 s**. (b) Lệnh Tray hỏng: thử 3 lần cách 30 s rồi **Agent tự dừng** (177 s sau khi Tray mất), trả DNS về DHCP, xóa 5 luật tường lửa + chính sách DoH | ✅ |
| 21 | F4 gỡ hợp pháp | Sai mật khẩu: từ chối, vẫn ghép đôi, audit `device.uninstall_failed`. Đúng: DNS trả về sau 1,3 s, service dừng, audit `device.uninstall`. **Lộ lỗi một lần sai bị đếm hai lần** (xem dưới); đã sửa và chạy lại: 1 lần sai = 1 dòng | ✅ sau sửa |
| 22 | F4 tạm nghỉ | `PAUSE_2H` hiệu lực 0,04 s, miền bị chặn mở được, `used_sec` +0 trong 20 s; `RESUME_CONTROL` 0,02 s, chặn lại | ✅ |
| 23 | F3 nghỉ mắt | Nhắc 20-20-20 sau đúng **60,1 s** dùng liên tục (cấu hình 1 phút) | ✅ |
| 24 | F1 thưởng giờ | Xác nhận nhiệm vụ → +30 phút sau 0,07 s | ✅ |
| 25 | F5 phiên + 2 bước | Qua HTTPS thật: cookie `ogk_session` **HttpOnly + Secure + SameSite=Lax**, hạn 12,0 giờ; JS không đọc được; storage trống; POST thiếu CSRF → 403; bật TOTP thì đăng nhập lại phải nhập mã 6 số | ✅ |
| 26 | Quyền xóa | Xóa tài khoản phụ huynh: Agent bỏ ghép đôi sau **0,1 s**, DNS trả về sau 1,3 s, luật tường lửa 7 → 0, đăng nhập lại bị từ chối | ✅ |

## Báo cáo kỹ thuật mạng

- **M1:** `pktmon` bắt gói trên card Wi-Fi (`M1_pktmon_dns.pcapng`, bản lọc trùng `M1_wifi_dns_dedup.pcapng`), mở bằng
  Wireshark: truy vấn hợp lệ đi lên 192.168.88.1; `www.google.com` được Agent đổi thành `forcesafesearch.google.com`
  trước khi gửi (`M1b_wireshark_wifi.png`); lọc theo miền bị chặn và 8.8.8.8: **0 gói** rời card mạng
  (`M1b_wireshark_mien_bi_chan_0_goi.png`). `pktmon` không bắt được loopback (cần Npcap) nên gói 127.0.0.1 dùng bản ghi
  giải mã của `dns_dump.py` (`../M1_dns_dump.md`).
- **M3:** #1, #2 (DoH bằng IP), #3 (DoT) bị tường lửa chặn khi service chạy; #8 tài khoản khác vẫn bị lọc DNS
  (`restricted-sim-01.example` → 0.0.0.0 dưới `ogk-be-na`) và không phá được Agent; #9 admin kill `pythonservice.exe` →
  SCM chạy lại sau **6,8 s**, IPC trả lời sau 6,95 s (khoảng mất DNS trong lúc đó không đo được: tiến trình đo lỗi khi
  chạy dưới quyền admin); #10 kill Tray → mở lại 83,8 s. #4 VPN, #6 Safe Mode, #7 USB: không thử (không có máy chủ VPN,
  cần khởi động lại / thiết bị vật lý).
- **M4 (service thật, `M4_service.json`):** DNS qua service p50 3,78 ms / p95 9,46 ms so với hỏi thẳng router p50 2,73 ms
  (thêm ≈ 1 ms); miền bị chặn p50 0,58 ms; CPU service lúc rảnh p50 0,1 %, p95 0,19 %; RAM service 40,7 MB, probe
  23,1 MB, Tray 6,5 MB.
- **M6:** lùi đồng hồ hệ thống 3 giờ bằng `Set-Date`: Agent phát hiện `-10800 s`, quota không đổi; trả giờ: `+10805 s`.

## 4 lỗi phát hiện khi chạy thật — đã sửa, có test

| Lỗi | Hậu quả | Sửa | Test |
|---|---|---|---|
| netsh từ chối `remoteip=::/0` nên luật `OGK-Block-DNS-Out-v6` **không bao giờ được tạo** | Trên mạng có IPv6, chương trình hỏi thẳng DNS IPv6 ngoài (vd `2001:4860:4860::8888`) vòng qua Agent (M3) | `netguard.IPV6_ALL` = dải `::-ffff:…:ffff` | `tests/agent/test_netguard.py` |
| Lùi đồng hồ → server (cùng máy) từ chối token "cấp ở tương lai" (`iat`) → Agent coi **mọi** 401 khi refresh là "bị thu hồi" | Agent **tự bỏ ghép đôi**, xóa dữ liệu, ngừng giám sát, trả mạng (đường vòng M3 #11) | Server bỏ kiểm `iat`; refresh trả `device_revoked` chỉ khi thiết bị thật sự bị thu hồi; Agent chỉ bỏ ghép đôi khi thấy đúng giá trị đó | S7b, I5b |
| Sai mật khẩu khi gỡ → client refresh token rồi gửi lại | Một lần sai bị đếm **hai lần** vào bộ đếm khóa 5 lần | Chỉ refresh khi 401 có `WWW-Authenticate: Bearer` (lỗi token) | I6 |
| Ghép đôi lại tạo `WsClient` thiếu `on_connected` | Sau khi bị gỡ rồi ghép lại, mất đồng bộ ngay khi WS nối lại (bản sửa M5) | Truyền `on_connected=self.sync.trigger` | test agent |

Ngoài ra: `install.ps1` thêm `-Python` và từ chối Python bản Microsoft Store (LocalSystem không chạy được).

## Tệp

`accept_a.log` (ca 1, 8–18, 20a, 22–24), `lock_seq.log` + `lock_seq_lan1.json` (ca 2, 3, 16, 5b), `04_lich.json`,
`05_idle.json`, `25_*`, `final_cases.json` (ca 21, 26), `21b_go_hop_phap_sau_sua.json`, `M4_service.json`, `09_accuracy.txt`,
`agent_service.log` (log của service), `admin_logs/` (4 đợt chạy quyền admin), `scenes/` (ảnh Tray + Chrome cho video).
