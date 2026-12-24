"""Ca 4 (lịch 7×48): tắt khung 30 phút hiện tại -> ân hạn -> khóa. Đo theo thông báo của chính Agent + màn hình khóa."""
import json
import time
from datetime import datetime, timedelta, timezone

from accept_a import Jiggle, put_policy
from lib import OUT, Log
from lock_seq import Notes, locked

log = Log("case04")
notes = Notes()
j = Jiggle()
local = datetime.now(timezone.utc) + timedelta(minutes=420)
if local.minute % 30 >= 27:
    time.sleep(240)
    local = datetime.now(timezone.utc) + timedelta(minutes=420)
day, slot = local.weekday(), local.hour * 2 + (local.minute >= 30)
grid = [[1] * 48 for _ in range(7)]
grid[day][slot] = 0
n0 = len(notes.items)
t0 = time.perf_counter()
v, dt_policy = put_policy(weekly_schedule=grid)
got = {}
while time.perf_counter() - t0 < 180 and "locked" not in got:
    for it in notes.items[n0:]:
        got.setdefault(it["kind"], round(it["_t"] - t0, 2))
    time.sleep(0.02)
t_lock_note = got.get("locked")
scr = None
if t_lock_note is not None:
    end = time.perf_counter() + 10
    while time.perf_counter() < end:
        if locked():
            scr = round(time.perf_counter() - t0, 2)
            break
        time.sleep(0.02)
j.stop.set()
put_policy()
res = {"tat_khung": f"{['T2','T3','T4','T5','T6','T7','CN'][day]} {slot // 2:02d}:{30 * (slot % 2):02d}",
       "agent_nhan_luat_sau_sec": round(dt_policy, 3) if dt_policy else None, "thong_bao_sec": got,
       "man_hinh_khoa_sau_sec": scr}
log(json.dumps(res, ensure_ascii=False))
(OUT / "04_lich.json").write_text(json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")
