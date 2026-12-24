"""Tổng hợp báo cáo (F3) — dùng CHUNG cho dashboard phụ huynh và màn hình của trẻ (NT5: hai bên
xem cùng một bộ số liệu, chỉ khác cách trình bày).

Hợp đồng với Agent để số liệu đúng:
  - Thời lượng dùng máy = tổng `duration_sec` của các sự kiện `app_stop` (thời gian ứng dụng đó ở
    tiền cảnh, ĐÃ trừ thời gian khóa máy/không thao tác > 5 phút). Agent không gửi trùng thời lượng
    cho hai ứng dụng chạy song song.
  - `domain_query` dùng để xếp hạng tên miền (đếm số lần), `blocked_*` để đếm số lần bị chặn.
Ngày/tuần được tính theo giờ địa phương (mặc định UTC+7) vì "hôm nay" của trẻ là theo giờ Việt Nam.
"""
import csv
import io
from collections import Counter, defaultdict
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from core.clock import utcnow
from models import Child, ChildRequest, Event
from schemas import (ChildRequestOut, DailyUsage, RankedItem, ReportOut, WeeklyUsage)

DEFAULT_TZ_OFFSET_MIN = 7 * 60      # Asia/Ho_Chi_Minh, không có giờ mùa hè
TOP_N = 10


def period_bounds(days: int, tz_offset_min: int, now: datetime | None = None) -> tuple[datetime, datetime]:
    """Trả (start_utc, local_start) — `days` ngày gần nhất tính theo lịch địa phương, gồm cả hôm nay."""
    now = now or utcnow()
    offset = timedelta(minutes=tz_offset_min)
    local_today = (now + offset).replace(hour=0, minute=0, second=0, microsecond=0)
    local_start = local_today - timedelta(days=days - 1)
    return local_start - offset, local_start


def _rows(db: Session, child_id: int, start_utc: datetime):
    return db.execute(select(Event.type, Event.subject, Event.duration_sec, Event.timestamp)
                      .where(Event.child_id == child_id, Event.timestamp >= start_utc)).all()


def _ranked(counter: Counter, seconds: dict[str, int] | None = None) -> list[RankedItem]:
    seconds = seconds or {}
    keys = sorted(counter, key=lambda k: (-seconds.get(k, 0), -counter[k], k))[:TOP_N]
    return [RankedItem(subject=k, count=counter[k], minutes=round(seconds.get(k, 0) / 60, 1)) for k in keys]


def build_report(db: Session, child: Child, days: int = 7,
                 tz_offset_min: int = DEFAULT_TZ_OFFSET_MIN, now: datetime | None = None) -> ReportOut:
    now = now or utcnow()
    start_utc, local_start = period_bounds(days, tz_offset_min, now)
    offset = timedelta(minutes=tz_offset_min)

    dates = [(local_start + timedelta(days=i)).date() for i in range(days)]
    usage_by_day: dict = {d: 0 for d in dates}
    blocked_by_day: dict = {d: 0 for d in dates}
    by_type: Counter = Counter()
    apps, app_sec = Counter(), defaultdict(int)
    domains, blocked_subj = Counter(), Counter()

    for typ, subject, dur, ts in _rows(db, child.id, start_utc):
        day = (ts + offset).date()
        if day not in usage_by_day:          # sự kiện "ở tương lai" (đồng hồ agent lệch) -> bỏ khỏi biểu đồ
            continue
        by_type[typ] += 1
        if typ == "app_stop":
            usage_by_day[day] += dur
            apps[subject] += 1
            app_sec[subject] += dur
        elif typ == "domain_query":
            domains[subject] += 1
        elif typ in ("blocked_app", "blocked_domain"):
            blocked_by_day[day] += 1
            blocked_subj[subject] += 1

    weekly: dict[str, int] = {}
    for d in dates:
        y, w, _ = d.isocalendar()
        key = f"{y}-W{w:02d}"
        weekly[key] = weekly.get(key, 0) + usage_by_day[d]

    reqs = db.scalars(select(ChildRequest).where(ChildRequest.child_id == child.id,
                                                 ChildRequest.created_at >= start_utc)
                      .order_by(ChildRequest.id.desc()).limit(50)).all()

    return ReportOut(
        child_id=child.id,
        period_start=dates[0].isoformat(), period_end=dates[-1].isoformat(),
        tz_offset_minutes=tz_offset_min,
        total_usage_minutes=round(sum(usage_by_day.values()) / 60, 1),
        daily=[DailyUsage(date=d.isoformat(), usage_minutes=round(usage_by_day[d] / 60, 1),
                          blocked_count=blocked_by_day[d]) for d in dates],
        weekly=[WeeklyUsage(week=k, usage_minutes=round(v / 60, 1)) for k, v in weekly.items()],
        top_apps=_ranked(apps, app_sec),
        top_domains=_ranked(domains),
        top_blocked=_ranked(blocked_subj),
        blocked={"blocked_app": by_type["blocked_app"], "blocked_domain": by_type["blocked_domain"]},
        counts_by_type=dict(by_type),
        requests=[ChildRequestOut.model_validate(r) for r in reqs],
    )


def _csv_safe(value) -> str:
    """Chống CSV/Formula injection: ô bắt đầu bằng = + - @ (hoặc tab/CR) sẽ bị Excel hiểu là công thức.
    `subject` do agent gửi lên, nên coi là dữ liệu không tin cậy."""
    s = str(value)
    return "'" + s if s and s[0] in "=+-@\t\r" else s


def export_csv(db: Session, child: Child, days: int = 7, tz_offset_min: int = DEFAULT_TZ_OFFSET_MIN,
               now: datetime | None = None) -> str:
    """Báo cáo tuần dạng CSV (NÊN CÓ của F3): một dòng cho mỗi (ngày, loại sự kiện, subject)."""
    start_utc, _ = period_bounds(days, tz_offset_min, now)
    offset = timedelta(minutes=tz_offset_min)
    agg: dict[tuple, list[int]] = defaultdict(lambda: [0, 0])
    for typ, subject, dur, ts in _rows(db, child.id, start_utc):
        cell = agg[((ts + offset).date().isoformat(), typ, subject)]
        cell[0] += 1
        cell[1] += dur

    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["date", "type", "subject", "count", "duration_minutes"])
    for (day, typ, subject), (count, dur) in sorted(agg.items()):
        w.writerow([day, typ, _csv_safe(subject), count, round(dur / 60, 1)])
    return "﻿" + buf.getvalue()      # BOM để Excel đọc đúng UTF-8 tiếng Việt
