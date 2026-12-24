"""Nghiệm thu các ca KHÓA MÁY với service thật (ca 3+2 quota, 16 Khóa ngay, 4 lịch 7×48, 5b Win+L).

Agent khóa bằng LockWorkStation (như Win+L) qua probe. Sau mỗi lần khóa, script trả luật về an toàn NGAY rồi chờ
người dùng mở khóa mới làm ca tiếp theo.
"""
import ctypes
import json
import math
import sys
import threading
import time
from datetime import datetime, timedelta, timezone

from accept_a import Jiggle, cmd, put_policy
from lib import OUT, Log, status

log = Log("lock_seq")
RES: dict = {}
WTS = ctypes.windll.wtsapi32


def locked() -> bool:
    """Màn hình khóa (Win+L/LockWorkStation) = input desktop chuyển sang Winlogon: tiến trình người dùng không mở
    được, hoặc tên khác "Default". Phiên bị ngắt (WTSDisconnected) cũng coi là khóa."""
    from lib import session_state
    if session_state() == 4:
        return True
    u = ctypes.windll.user32
    h = u.OpenInputDesktop(0, False, 0x0100)
    if not h:
        return True
    buf, n = ctypes.create_unicode_buffer(64), ctypes.c_ulong()
    u.GetUserObjectInformationW(h, 2, buf, 128, ctypes.byref(n))
    u.CloseDesktop(h)
    return buf.value.lower() != "default"


class Notes:
    """Đọc hộp thư thông báo của Tray (long-poll IPC) trong luồng nền, kèm mốc thời gian."""

    def __init__(self):
        from agent.service.ipc import IpcClient
        self.c = IpcClient.from_info("tray", timeout=40)
        self.after = self.c.call("GET", "/v1/notifications?after=0&wait=0")[1]["last"]
        self.items: list[dict] = []
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while True:
            try:
                d = self.c.call("GET", f"/v1/notifications?after={self.after}&wait=25")[1]
                self.after = d["last"]
                for it in d["items"]:
                    it["_t"] = time.perf_counter()
                    self.items.append(it)
            except Exception:
                time.sleep(1)


def wait_locked(timeout):
    t0 = time.perf_counter()
    while time.perf_counter() - t0 < timeout:
        if locked():
            return time.perf_counter()
        time.sleep(0.02)
    return None


def wait_unlocked():
    log("… chờ người dùng mở khóa máy")
    while locked():
        time.sleep(1)
    log("đã mở khóa")
    time.sleep(5)


def save():
    (OUT / "lock_seq.json").write_text(json.dumps(RES, indent=2, ensure_ascii=False), encoding="utf-8")


def case_quota(notes: Notes):
    """Ca 3 + 2: cảnh báo 10/5/1 phút, ân hạn 60 s, khóa đúng hạn; đồng thời so used_sec với đồng hồ thật."""
    put_policy()
    time.sleep(3)
    st = status()
    extra = st["remaining_sec"] - st["quota_sec"] + st["used_sec"]     # giây được cộng hôm nay (xin thêm giờ, thưởng)
    q = max(0, math.ceil((st["used_sec"] + 630 - extra) / 60))
    put_policy(daily_quota={"weekday_minutes": q, "weekend_minutes": q})
    j = Jiggle()
    time.sleep(3)
    st = status()
    log(f"extra hôm nay {extra} s")
    t0, used0, rem0 = time.perf_counter(), st["used_sec"], st["remaining_sec"]
    log(f"quota {q} phút, còn {rem0} s")
    n0 = len(notes.items)
    tl = wait_locked(rem0 + 300)
    st_lock = status()
    j.stop.set()
    v, dt = put_policy()          # trả quota 1440 ngay
    evs = [{"kind": it["kind"], "t_sec": round(it["_t"] - t0, 1), "msg": it["message"][:80]}
           for it in notes.items[n0:] if it["kind"] in ("warning", "grace", "locked")]
    grace = next((e["t_sec"] for e in evs if e["kind"] == "grace"), None)
    RES["03_02_quota"] = {
        "quota_phut": q, "extra_hom_nay_sec": extra, "remaining_luc_dau_sec": rem0, "thong_bao": evs,
        "khoa_luc_sec": round(tl - t0, 1) if tl else None,
        "an_han_thuc_te_sec": round(tl - t0 - grace, 1) if tl and grace is not None else None,
        "used_tang": st_lock["used_sec"] - used0, "wall_den_luc_khoa_sec": round(tl - t0, 1) if tl else None,
        "state_luc_khoa": st_lock["state"], "khoi_phuc_quota_sau_sec": dt}
    log(json.dumps(RES["03_02_quota"], ensure_ascii=False))
    save()
    if tl:
        wait_unlocked()


def case_lock_now():
    t0 = time.perf_counter()
    cmd("LOCK_NOW")
    tl = wait_locked(30)
    RES["16_lock_now"] = {"khoa_sau_sec": round(tl - t0, 3) if tl else None}
    log(json.dumps(RES["16_lock_now"]))
    time.sleep(2)
    try:
        cmd("UNLOCK")         # trả trạng thái Agent về bình thường (người dùng vẫn tự mở khóa Windows)
    except Exception as e:
        log("UNLOCK:", e)
    save()
    if tl:
        wait_unlocked()


def case_schedule(notes=None):
    local = datetime.now(timezone.utc) + timedelta(minutes=420)
    day, slot = local.weekday(), local.hour * 2 + (local.minute >= 30)
    if local.minute % 30 >= 28:          # tránh đổi khung giữa chừng
        time.sleep(150)
        local = datetime.now(timezone.utc) + timedelta(minutes=420)
        day, slot = local.weekday(), local.hour * 2 + (local.minute >= 30)
    grid = [[1] * 48 for _ in range(7)]
    grid[day][slot] = 0
    t0 = time.perf_counter()
    n0 = len(notes.items) if notes else 0
    v, dt_policy = put_policy(weekly_schedule=grid)
    tl = wait_locked(150)
    evs = [{'kind': it['kind'], 't_sec': round(it['_t'] - t0, 1), 'msg': it['message'][:70]} for it in (notes.items[n0:] if notes else []) if it['kind'] in ('warning', 'grace', 'locked')]
    put_policy()
    RES["04_lich"] = {"tat_khung": f"thu {day + 2} khung {slot // 2:02d}:{30 * (slot % 2):02d}",
                      "agent_nhan_luat_sau_sec": dt_policy,
                      "khoa_sau_khi_luu_sec": round(tl - t0, 3) if tl else None,
                      "khoa_sau_khi_agent_nhan_luat_sec": round(tl - t0 - dt_policy, 3) if tl and dt_policy else None, "thong_bao": evs}
    log(json.dumps(RES["04_lich"], ensure_ascii=False))
    save()
    if tl:
        wait_unlocked()


def case_winl():
    """Ca 5b: Win+L 60 s -> used_sec không tăng."""
    j = Jiggle()
    time.sleep(3)
    j.stop.set()
    u0 = status()["used_sec"]
    ctypes.windll.user32.LockWorkStation()
    wait_locked(10)
    time.sleep(60)
    u1 = status()["used_sec"]
    RES["05b_win_L"] = {"used_tang_trong_60s_khoa": u1 - u0, "state": status()["state"]}
    log(json.dumps(RES["05b_win_L"]))
    save()
    wait_unlocked()


if __name__ == "__main__":
    notes = Notes()
    steps = {"quota": lambda: case_quota(notes), "lock": case_lock_now, "lich": lambda: case_schedule(notes), "winl": case_winl}
    for name in (sys.argv[1:] or ["lock", "lich", "winl", "quota"]):
        log(f"===== {name} =====")
        try:
            steps[name]()
        except Exception as e:
            log("LỖI", repr(e))
            put_policy()
    log("XONG", json.dumps(RES, ensure_ascii=False))
