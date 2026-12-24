"""F1 — Bộ đếm thời gian sử dụng thực. Mỗi test ghi rõ tiêu chí nghiệm thu của đề bài mà nó kiểm."""
from datetime import datetime, timedelta

from agent.service.policy import DEFAULT_CONFIG, Policy
from agent.service.screentime import GRACE, LOCKED, OK, ActivityMeter, EyeBreakReminder, ScreenTime

MONDAY_10H = datetime(2026, 11, 9, 10, 0, 0)        # Thứ Hai 10:00 (trong khung 07:00–21:00)
ALL_DAY = [[1] * 48 for _ in range(7)]
DAYTIME = [[1 if 14 <= i < 42 else 0 for i in range(48)] for _ in range(7)]     # 07:00–21:00


def make_policy(weekday=90, weekend=120, schedule=None, **extra) -> Policy:
    cfg = {**DEFAULT_CONFIG, "daily_quota": {"weekday_minutes": weekday, "weekend_minutes": weekend},
           "weekly_schedule": schedule or ALL_DAY, **extra}
    return Policy(version=1, policy_id=1, config=cfg)


def run(st: ScreenTime, policy: Policy, seconds: int, start: datetime, counted: float = 1.0, cat=None):
    """Chạy `seconds` nhịp 1 giây; trả (danh sách notice, quyết định cuối, giờ kết thúc)."""
    notices, dec, t = [], None, start
    for _ in range(seconds):
        t += timedelta(seconds=1)
        dec = st.tick(counted, 1.0, t, policy, cat)
        notices += [(round((t - start).total_seconds()), n) for n in dec.notices]
    return notices, dec, t


def test_quota_3_minutes_locks_on_time():
    """Tiêu chí F1: 'Đặt quota 3 phút, hệ thống khóa đúng hạn' (+ ân hạn 60 s để lưu bài)."""
    st, pol = ScreenTime(), make_policy(weekday=3)
    notices, dec, _ = run(st, pol, 179, MONDAY_10H)
    assert dec.state == OK
    _, dec, _ = run(st, pol, 1, MONDAY_10H + timedelta(seconds=179))
    assert dec.state == GRACE and dec.grace_left == 60          # hết quota đúng giây thứ 180
    _, dec, _ = run(st, pol, 59, MONDAY_10H + timedelta(seconds=180))
    assert dec.state == GRACE
    _, dec, _ = run(st, pol, 1, MONDAY_10H + timedelta(seconds=239))
    assert dec.state == LOCKED and dec.lock_reason == "quota"    # khóa đúng 180 s + 60 s ân hạn


def test_warnings_10_5_1_minutes_each_once():
    """Tiêu chí F1: 'Cảnh báo trước 10, 5 và 1 phút' — mỗi mốc đúng một lần, đúng thời điểm."""
    st, pol = ScreenTime(), make_policy(weekday=15)
    notices, _, _ = run(st, pol, 15 * 60, MONDAY_10H)
    warn_times = [t for t, n in notices if n.kind == "warning"]
    assert warn_times == [5 * 60, 10 * 60, 14 * 60]            # còn 10', còn 5', còn 1'
    assert [n.kind for _, n in notices][-1] == "grace"


def test_short_quota_gives_single_combined_warning():
    """Quota 3 phút vượt cả mốc 10' và 5' ngay từ đầu -> chỉ MỘT cảnh báo 'còn 3 phút', rồi mốc 1'."""
    st, pol = ScreenTime(), make_policy(weekday=3)
    notices, _, _ = run(st, pol, 180, MONDAY_10H)
    warnings = [(t, round(n.seconds)) for t, n in notices if n.kind == "warning"]
    assert warnings[0] == (1, 179) and warnings[1][0] == 120 and len(warnings) == 2


def test_idle_over_5_minutes_is_not_counted():
    """Tiêu chí F1: không tính khi không có thao tác quá 5 phút (trừ ngược cả quãng rảnh)."""
    meter, used = ActivityMeter(), 0.0
    for _ in range(60):                       # 1 phút dùng thật
        used += meter.count(1, True, 0.5, 300)
    for idle in range(1, 601):                # 10 phút bỏ đi
        used += meter.count(1, True, float(idle), 300)
    for _ in range(60):                       # quay lại dùng 1 phút
        used += meter.count(1, True, 0.5, 300)
    assert abs(used - 120) <= 2               # đề cho phép sai số ≤ ±30 s/giờ


def test_short_idle_still_counted():
    """Đọc bài 4 phút không chạm chuột vẫn là đang dùng máy."""
    meter = ActivityMeter()
    used = sum(meter.count(1, True, float(i), 300) for i in range(1, 241))
    assert used == 240


def test_locked_session_and_no_probe():
    meter = ActivityMeter()
    assert meter.count(1, False, None, 300) == 0       # màn hình khóa / không ai đăng nhập
    assert meter.count(1, True, None, 300) == 1        # chưa có probe -> tính (thận trọng)


def test_outside_schedule_locks_immediately():
    """Tiêu chí F1: 'Ngoài khung giờ cho phép, máy bị khóa trong 5 giây' — không có ân hạn khi mới mở máy."""
    st, pol = ScreenTime(), make_policy(schedule=DAYTIME)      # 07:00–21:00
    dec = st.tick(1, 1, datetime(2026, 11, 9, 22, 15), pol)
    assert dec.state == LOCKED and dec.lock_reason == "schedule"


def test_schedule_end_warns_then_grace():
    """Đang dùng lúc 20:50 -> cảnh báo trước khi hết KHUNG GIỜ (21:00), rồi ân hạn 60 s, rồi khóa."""
    st, pol = ScreenTime(), make_policy(schedule=DAYTIME)
    notices, dec, _ = run(st, pol, 11 * 60, datetime(2026, 11, 9, 20, 50))
    kinds = [n.kind for _, n in notices]
    assert kinds.count("warning") == 3 and "grace" in kinds and dec.state == LOCKED
    assert dec.lock_reason == "schedule"


def test_add_time_unlocks_and_rearms_warnings():
    st, pol = ScreenTime(), make_policy(weekday=1, grace_seconds=0)
    _, dec, t = run(st, pol, 61, MONDAY_10H)
    assert dec.state == LOCKED
    st.add_time(15 * 60)                       # lệnh ADD_TIME_15M
    notices, dec, _ = run(st, pol, 1, t)
    assert dec.state == OK and notices[0][1].kind == "unlocked"
    notices, _, _ = run(st, pol, 15 * 60, t + timedelta(seconds=1))
    assert [n.kind for _, n in notices].count("warning") == 3      # 10/5/1 được nạp lại


def test_parent_lock_now_and_unlock():
    st, pol = ScreenTime(), make_policy()
    st.lock_now()
    dec = st.tick(1, 1, MONDAY_10H, pol)
    assert dec.state == LOCKED and dec.lock_reason == "parent" and dec.notices[0].kind == "locked"
    st.unlock(pol, MONDAY_10H)
    dec = st.tick(1, 1, MONDAY_10H, pol)
    assert dec.state == OK and not st.override_today        # chỉ gỡ khóa của phụ huynh, quota vẫn còn


def test_unlock_when_quota_exhausted_overrides_rest_of_day():
    st, pol = ScreenTime(), make_policy(weekday=1, grace_seconds=0)
    _, dec, t = run(st, pol, 61, MONDAY_10H)
    assert dec.state == LOCKED
    st.unlock(pol, t)
    dec = st.tick(1, 1, t, pol)
    assert dec.state == OK and st.override_today


def test_new_day_resets_usage_and_weekend_quota():
    st, pol = ScreenTime(), make_policy(weekday=90, weekend=120)
    run(st, pol, 600, MONDAY_10H)
    assert st.used == 600
    sat = datetime(2026, 11, 14, 9, 0)
    dec = st.tick(0, 1, sat, pol)
    assert st.used == 0 and dec.quota_sec == 120 * 60


def test_category_budget_is_independent_counter():
    """F1 NÊN CÓ: 'Hai bộ đếm độc lập hoạt động đúng' — game 1 phút, tổng 90 phút."""
    st = ScreenTime()
    pol = make_policy(category_budgets_minutes={"games": 1})
    _, dec, t = run(st, pol, 30, MONDAY_10H, cat="education")
    _, dec, t = run(st, pol, 59, t, cat="games")
    assert "games" not in dec.exhausted_categories
    notices, dec, t = run(st, pol, 1, t, cat="games")
    assert dec.exhausted_categories == {"games"} and notices[0][1].kind == "category_exhausted"
    assert dec.state == OK and st.used == 90                 # tổng vẫn đếm bình thường, máy KHÔNG khóa


def test_state_survives_restart():
    """Agent bị kết thúc rồi SCM chạy lại: quota đã dùng không bị reset (chống 'tắt agent để có thêm giờ')."""
    st, pol = ScreenTime(), make_policy()
    run(st, pol, 300, MONDAY_10H)
    st.lock_now()
    restored = ScreenTime(st.to_state())
    assert restored.used == 300 and restored.manual_lock


def test_eye_break_20_20_20_reminder():
    """F3 CÓ THÌ TỐT: nhắc sau 20 phút hoạt động liên tục; rời máy ≥ 20 s = đã nghỉ, đếm lại; 0 = tắt."""
    eyes = EyeBreakReminder()
    every = Policy(1, None, {**DEFAULT_CONFIG}).eye_break_sec
    assert every == 20 * 60
    fired = [eyes.tick(1, 1, every) for _ in range(20 * 60)]
    assert fired.count(True) == 1 and fired[-1] is True
    for _ in range(10 * 60):
        eyes.tick(1, 1, every)
    for _ in range(25):                          # nghỉ 25 giây -> coi như đã nghỉ mắt
        assert not eyes.tick(0, 1, every)
    assert sum(eyes.tick(1, 1, every) for _ in range(19 * 60)) == 0
    for _ in range(10):                          # rời máy 10 s chưa đủ, vẫn cộng dồn
        eyes.tick(0, 1, every)
    assert sum(eyes.tick(1, 1, every) for _ in range(60)) == 1
    assert not any(eyes.tick(1, 1, 0) for _ in range(3000))   # tắt
