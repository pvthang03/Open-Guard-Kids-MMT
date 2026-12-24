"""Hỏi DNS 127.0.0.1 liên tục (mỗi 50 ms) trong N giây, ghi các quãng không có trả lời (service bị kill / khởi động lại)."""
import json
import sys
import time

from lib import OUT, ROOT

sys.path.insert(0, str(ROOT / "agent" / "tools"))
from measure_dns import query  # noqa: E402

dur, name = float(sys.argv[1]), sys.argv[2]
t0 = time.perf_counter()
rows = []
while time.perf_counter() - t0 < dur:
    t = time.perf_counter() - t0
    _lat, m = query("127.0.0.1", "restricted-sim-01.example", timeout=0.25)
    rows.append((round(t, 3), m is not None))
    time.sleep(0.05)
gaps, start = [], None
for t, ok in rows:
    if not ok and start is None:
        start = t
    if ok and start is not None:
        gaps.append({"tu_sec": start, "den_sec": t, "dai_sec": round(t - start, 3)})
        start = None
if start is not None:
    gaps.append({"tu_sec": start, "den_sec": None})
(OUT / f"{name}.json").write_text(json.dumps({"so_truy_van": len(rows), "khoang_mat_DNS": gaps}, indent=2), encoding="utf-8")
