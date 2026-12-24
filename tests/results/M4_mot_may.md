# M4 — Số đo hiệu năng trên máy Windows thật (một máy)

> Sinh tự động bởi `agent/tools/bench_local.py` lúc 2026-11-21 18:11. Dữ liệu thô: `tests/results/m4_raw/`.

| Thông số | Giá trị |
|---|---|
| Hệ điều hành | Windows-11-10.0.26200-SP0 |
| CPU | Intel(R) Core(TM) 7 240H · 16 luồng |
| RAM | 15.6 GB |
| Python | 3.13.7 |
| Commit | `9e97ef7` (+ thay đổi chưa commit của đợt 2026-11-19) |
| Mạng | Wi-Fi, DNS gốc `192.168.88.1` (router) |
| Cách chạy | Server (uvicorn) và Agent cùng máy, mỗi bên một tiến trình. Agent chạy bằng `agent_sandbox.py`: đúng mã của service, chỉ bỏ ACL / khóa phiên / kết thúc tiến trình / sửa DNS hệ thống (cần admin) |
| Thời gian Agent khởi động tới khi DNS proxy trả lời | 1.12 s |

## 1. CPU và RAM của tiến trình Agent

`psutil.Process(pid)` của riêng tiến trình Agent, mỗi giây 1 mẫu, 60 mẫu mỗi trạng thái. CPU tính theo % của **một lõi**; RAM là RSS. Cao điểm: một tiến trình khác bắn truy vấn DNS liên tục không nghỉ vào proxy; Agent vẫn quét tiến trình thật 2 s/lần, đếm giờ, heartbeat.

| Trạng thái | Số mẫu | CPU p50 | CPU p95 | CPU TB | CPU max |
|---|---|---|---|---|---|
| Rảnh | 60 | 0.0 % | 1.6 % | 0.4 % | 1.6 % |
| Cao điểm | 60 | 11.7 % | 31.3 % | 14.6 % | 37.5 % |

| Trạng thái | Số mẫu | RAM p50 | RAM p95 | RAM TB | RAM max |
|---|---|---|---|---|---|
| Rảnh | 60 | 35.4 MB | 35.4 MB | 35.3 MB | 35.4 MB |
| Cao điểm | 60 | 35.6 MB | 35.6 MB | 35.6 MB | 35.6 MB |

## 2. Độ trễ phân giải DNS

Truy vấn A qua UDP, `time.perf_counter` từ lúc gửi tới khi nhận phản hồi khớp ID. Tên miền lấy vòng tròn từ các miền *được phép* của bộ kiểm thử; trước khi đo mỗi tên được hỏi DNS gốc 1 lần (làm nóng, không tính); hai loạt "không / có Agent" chạy xen kẽ từng mẫu và đổi thứ tự luân phiên. Tên bị chặn là tên con khác nhau của miền mô phỏng `restricted-sim-01.example`.

| Cấu hình | Số mẫu | p50 | p95 | TB | max |
|---|---|---|---|---|---|
| Không Agent (hỏi thẳng `192.168.88.1`) | 100 | 3.58 ms | 102.60 ms | 22.98 ms | 164.24 ms |
| Có Agent (127.0.0.1 → `192.168.88.1`) | 100 | 3.75 ms | 102.33 ms | 21.82 ms | 134.48 ms |
| Có Agent, tên bị chặn (trả lời tại chỗ) | 100 | 0.42 ms | 0.56 ms | 0.45 ms | 1.21 ms |

Mẫu lỗi / hết giờ (không tính): không Agent 0, có Agent 0, bị chặn 0.

Agent cộng thêm **+0.17 ms** ở p50 và **-0.27 ms** ở p95.

## 3. Độ trễ áp dụng chính sách từ dashboard tới Agent

| Phép đo | Số mẫu | p50 | p95 | TB | max | Yêu cầu đề |
|---|---|---|---|---|---|---|
| Lệnh khẩn `ADD_TIME_15M`: `created_at` → `acked_at` trong DB server (đẩy qua WS: 50/50) | 50 | 2.01 ms | 5.79 ms | 2.79 ms | 6.43 ms | < 5 s |
| Lệnh khẩn, theo log Agent (giờ tin cậy của Agent − `created_at`, độ phân giải 10 ms) | 50 | 10.00 ms | 10.00 ms | 10.00 ms | 10.00 ms | < 5 s |
| Thay đổi policy: `PUT /policies` → Agent báo phiên bản mới (đã kiểm HMAC) | 50 | 52.04 ms | 86.92 ms | 55.14 ms | 113.96 ms | ≤ 60 s |

Lệnh khẩn đo bằng hai mốc giờ của **cùng đồng hồ server** (không có sai số lệch đồng hồ): gồm đẩy qua WebSocket, Agent thực thi, gửi ACK, server ghi DB. Policy đo bằng `perf_counter` ở phía "dashboard": gồm server tạo phiên bản + ký HMAC, đẩy `policy_updated`, Agent tải + kiểm chữ ký + áp dụng.

## 4. Nghiệm thu F2 qua DNS proxy với DNS gốc thật

```
moet.gov.vn                              education       mong đợi=allow     thực tế=allow     OK
hcmus.edu.vn                             education       mong đợi=allow     thực tế=allow     OK
vnedu.vn                                 education       mong đợi=allow     thực tế=allow     OK
olm.vn                                   education       mong đợi=allow     thực tế=allow     OK
hocmai.vn                                education       mong đợi=allow     thực tế=allow     OK
vietjack.com                             education       mong đợi=allow     thực tế=allow     OK
loigiaihay.com                           education       mong đợi=allow     thực tế=allow     OK
www.khanacademy.org                      education       mong đợi=allow     thực tế=allow     OK
vi.wikipedia.org                         education       mong đợi=allow     thực tế=allow     OK
duolingo.com                             education       mong đợi=allow     thực tế=allow     OK
scratch.mit.edu                          education       mong đợi=allow     thực tế=allow     OK
studio.code.org                          education       mong đợi=allow     thực tế=allow     OK
britannica.com                           education       mong đợi=allow     thực tế=allow     OK
www.oxfordlearnersdictionaries.com       education       mong đợi=allow     thực tế=allow     OK
dictionary.cambridge.org                 education       mong đợi=allow     thực tế=allow     OK
laban.vn                                 education       mong đợi=allow     thực tế=allow     OK
gutenberg.org                            education       mong đợi=allow     thực tế=allow     OK
quizlet.com                              education       mong đợi=allow     thực tế=allow     OK
classroom.google.com                     education       mong đợi=allow     thực tế=allow     OK
natgeokids.com                           education       mong đợi=allow     thực tế=allow     OK
youtubekids.com                          entertainment   mong đợi=allow     thực tế=allow     OK
pbskids.org                              entertainment   mong đợi=allow     thực tế=allow     OK
cartoonnetwork.com                       entertainment   mong đợi=allow     thực tế=allow     OK
nickjr.com                               entertainment   mong đợi=allow     thực tế=allow     OK
sesamestreet.org                         entertainment   mong đợi=allow     thực tế=allow     OK
vtv.vn                                   entertainment   mong đợi=allow     thực tế=allow     OK
zingmp3.vn                               entertainment   mong đợi=allow     thực tế=allow     OK
nxbkimdong.com.vn                        entertainment   mong đợi=allow     thực tế=allow     OK
lego.com                                 entertainment   mong đợi=allow     thực tế=allow     OK
disney.com                               entertainment   mong đợi=allow     thực tế=allow     OK
facebook.com                             social_network  mong đợi=block     thực tế=block     OK
www.instagram.com                        social_network  mong đợi=block     thực tế=block     OK
tiktok.com                               social_network  mong đợi=block     thực tế=block     OK
twitter.com                              social_network  mong đợi=block     thực tế=block     OK
reddit.com                               social_network  mong đợi=block     thực tế=block     OK
discord.com                              social_network  mong đợi=block     thực tế=block     OK
snapchat.com                             social_network  mong đợi=block     thực tế=block     OK
pinterest.com                            social_network  mong đợi=block     thực tế=block     OK
roblox.com                               games           mong đợi=allow     thực tế=allow     OK
www.minecraft.net                        games           mong đợi=allow     thực tế=allow     OK
poki.com                                 games           mong đợi=allow     thực tế=allow     OK
friv.com                                 games           mong đợi=allow     thực tế=allow     OK
coolmathgames.com                        games           mong đợi=allow     thực tế=allow     OK
chess.com                                games           mong đợi=allow     thực tế=allow     OK
store.steampowered.com                   games           mong đợi=allow     thực tế=allow     OK
dns.google                               doh             mong đợi=nxdomain  thực tế=nxdomain  OK
cloudflare-dns.com                       doh             mong đợi=nxdomain  thực tế=nxdomain  OK
dns.quad9.net                            doh             mong đợi=nxdomain  thực tế=nxdomain  OK
doh.opendns.com                          doh             mong đợi=nxdomain  thực tế=nxdomain  OK
dns.nextdns.io                           doh             mong đợi=nxdomain  thực tế=nxdomain  OK
restricted-sim-01.example                simulated       mong đợi=block     thực tế=block     OK
www.restricted-sim-02.example            simulated       mong đợi=block     thực tế=block     OK
cdn.restricted-sim-03.example            simulated       mong đợi=block     thực tế=block     OK
restricted-sim-04.example                simulated       mong đợi=block     thực tế=block     OK
restricted-sim-05.example                simulated       mong đợi=block     thực tế=block     OK
a.b.restricted-sim-06.example            simulated       mong đợi=block     thực tế=block     OK
restricted-sim-07.example                simulated       mong đợi=block     thực tế=block     OK
site.ogk-blocked.test                    simulated       mong đợi=block     thực tế=block     OK
blocked-test.example                     simulated       mong đợi=block     thực tế=block     OK
sample-blocked.example                   simulated       mong đợi=block     thực tế=block     OK

Đúng 60/60 (100.0%)  |  chặn được 23/23 miền cần chặn (100.0%)  |  dương tính giả giáo dục: 0 []
```

**Giới hạn:** server và Agent cùng một máy nên mục 3 không có độ trễ mạng LAN giữa hai máy; Agent không chạy dưới dạng Windows Service (cần admin). Các con số mục 1–2 là của chính tiến trình Agent trên máy này.
