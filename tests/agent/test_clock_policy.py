"""M6 (chống chỉnh đồng hồ) + F4 (kiểm HMAC policy) + lịch 7×48."""
import copy
import hashlib
import hmac
import json
from datetime import datetime

from agent.service import policy as pol
from agent.service.clock import TrustedClock, parse_iso
from agent.service.policy import DEFAULT_CONFIG, Policy, offline_mode
from agent.service.screentime import ActivityMeter, ScreenTime


class FakeTime:
    def __init__(self, wall=1_762_650_000.0):     # 2025-11-09 ~ 01:00Z
        self.wall, self.mono = wall, 1000.0

    def advance(self, s):
        self.wall += s
        self.mono += s


# ───────────────────────── M6: đồng hồ tin cậy ─────────────────────────
def test_rollback_3h_does_not_add_quota_and_is_detected():
    """Tiêu chí F1: 'Lùi đồng hồ 3 giờ: quota không được tăng, sự kiện bị ghi nhận'."""
    ft = FakeTime()
    clock = TrustedClock(wall=lambda: ft.wall, mono=lambda: ft.mono, jump_threshold=60)
    policy = Policy(1, 1, {**DEFAULT_CONFIG, "daily_quota": {"weekday_minutes": 30, "weekend_minutes": 30},
                           "weekly_schedule": [[1] * 48] * 7})
    st, meter = ScreenTime(), ActivityMeter()
    for _ in range(600):                                   # dùng 10 phút
        ft.advance(1)
        st.tick(meter.count(1, True, 0, 300), 1, clock.local(420), policy)
    remaining_before = 30 * 60 - st.used
    day_before = st.day

    ft.wall -= 3 * 3600                                    # trẻ lùi đồng hồ Windows 3 giờ
    jump = clock.check_jump()
    assert jump is not None and abs(jump + 10800) < 1      # phát hiện lùi ~3 giờ -> ghi sự kiện

    ft.advance(1)
    dec = st.tick(meter.count(1, True, 0, 300), 1, clock.local(420), policy)
    assert st.day == day_before                            # không "về hôm qua"
    assert dec.remaining_sec == remaining_before - 1       # quota KHÔNG tăng


def test_forward_jump_does_not_reset_quota():
    """Tua đồng hồ sang ngày mai để quota reset -> không có tác dụng."""
    ft = FakeTime()
    clock = TrustedClock(wall=lambda: ft.wall, mono=lambda: ft.mono)
    before = clock.local(420).date()
    ft.wall += 86400
    assert clock.check_jump() is not None
    assert clock.local(420).date() == before


def test_server_sync_reanchors_and_reports_skew():
    ft = FakeTime()
    clock = TrustedClock(wall=lambda: ft.wall, mono=lambda: ft.mono)
    skew = clock.sync_server(ft.wall + 500, rtt=0.2)       # đồng hồ máy chậm 500 s so với server
    assert abs(skew - 500.1) < 1e-6
    assert abs(clock.now() - (ft.wall + 500.1)) < 1e-6
    ft.advance(10)
    assert abs(clock.now() - (ft.wall + 500.1)) < 1e-6     # tiếp tục chạy theo monotonic


def test_restore_after_reboot_with_clock_set_back():
    ft = FakeTime()
    clock = TrustedClock(wall=lambda: ft.wall, mono=lambda: ft.mono)
    last_trusted = ft.wall + 7200                           # lần chạy trước đã thấy giờ muộn hơn 2 giờ
    back = clock.restore(last_trusted)
    assert back is not None and back < 0 and clock.now() >= last_trusted


def test_parse_iso():
    assert parse_iso("1970-01-01T00:01:00Z") == 60


# ───────────────────────── F4: HMAC policy ─────────────────────────
def _server_sign(secret: str, p: dict) -> str:
    """Đúng đoạn mã mẫu trong hợp đồng Agent–Server (§5.2: kiểm HMAC policy)."""
    msg = json.dumps({"config": p["config"], "device_id": p["device_id"], "version": p["version"]},
                     sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hmac.new(secret.encode(), msg, hashlib.sha256).hexdigest()


def _policy_out(secret="s3cr3t-device-key", **cfg):
    config = copy.deepcopy(DEFAULT_CONFIG)             # sao chép sâu: test sửa config không ảnh hưởng test khác
    config["domains"]["blacklist"] = ["trò-chơi.example"]
    p = {"device_id": 7, "policy_id": 3, "version": 5, "config": {**config, **cfg}}
    p["hmac_signature"] = _server_sign(secret, p)
    return p


def test_hmac_valid_policy_accepted():
    assert pol.verify(_policy_out(), "s3cr3t-device-key", 7)


def test_tampered_policy_rejected():
    """F4: agent từ chối policy bị sửa đổi (vd trẻ nới quota trong bộ đệm / trên đường truyền)."""
    p = _policy_out()
    p["config"]["daily_quota"]["weekday_minutes"] = 600
    assert not pol.verify(p, "s3cr3t-device-key", 7)
    p = _policy_out()
    p["version"] = 6
    assert not pol.verify(p, "s3cr3t-device-key", 7)


def test_wrong_key_or_device_rejected():
    assert not pol.verify(_policy_out(), "khoa-cua-may-khac", 7)
    assert not pol.verify(_policy_out(), "s3cr3t-device-key", 8)     # policy của máy khác
    assert not pol.verify({"version": 1}, "x", 7)                      # thiếu trường


# ───────────────────────── lịch 7×48 & ngoại tuyến ─────────────────────────
def test_schedule_matrix_resolution_30_min():
    sched = [[0] * 48 for _ in range(7)]
    sched[0][20] = 1                                       # Thứ Hai 10:00–10:30
    p = Policy(1, 1, {**DEFAULT_CONFIG, "weekly_schedule": sched})
    assert p.schedule_allows(datetime(2026, 11, 9, 10, 0))
    assert p.schedule_allows(datetime(2026, 11, 9, 10, 29, 59))
    assert not p.schedule_allows(datetime(2026, 11, 9, 10, 30))
    assert not p.schedule_allows(datetime(2026, 11, 10, 10, 0))    # Thứ Ba
    assert p.seconds_until_schedule_block(datetime(2026, 11, 9, 10, 20)) == 600


def test_offline_expiry_modes():
    p = Policy.default()                                   # max_days=7, fail_closed
    now = 1_800_000_000.0
    assert offline_mode(p, now - 6 * 86400, now) is None
    assert offline_mode(p, now - 8 * 86400, now) == "fail_closed"
    p2 = Policy(1, 1, {**DEFAULT_CONFIG, "offline": {"max_days": 3, "on_expire": "fail_open"}})
    assert offline_mode(p2, now - 4 * 86400, now) == "fail_open"
    assert offline_mode(p, None, now) is None              # chưa từng đồng bộ (vừa cài)
