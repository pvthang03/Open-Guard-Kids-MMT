"""UNIT TEST (bổ sung v1.1) — hàm thuần, không gọi API."""
from datetime import datetime

import pytest
from pydantic import ValidationError

from core.constants import ALWAYS_ALLOW_DOMAINS
from core.security import create_child_view_token, create_parent_access_token, decode_token
from models import AuditLog
from routers.device import _concerns_child
from schemas import ChildRequestCreate, PolicyConfig
from services.policy import normalize_config
from services.reports import _csv_safe, period_bounds


def test_11_csv_formula_injection_is_neutralised():
    for bad in ("=1+1", "+cmd", "-2+3", "@SUM(A1)", "\tx"):
        assert _csv_safe(bad).startswith("'")
    assert _csv_safe("wikipedia.org") == "wikipedia.org" and _csv_safe(42) == "42"


def test_12_report_period_uses_local_calendar_days():
    # 2026-11-09 18:30 UTC = 2026-11-10 01:30 giờ VN -> "hôm nay" là 10/11 theo giờ VN
    start_utc, local_start = period_bounds(1, 420, now=datetime(2026, 11, 9, 18, 30))
    assert local_start == datetime(2026, 11, 10) and start_utc == datetime(2026, 11, 9, 17, 0)
    start_utc, local_start = period_bounds(7, 420, now=datetime(2026, 11, 9, 18, 30))
    assert local_start == datetime(2026, 11, 4)


def test_13_child_request_validation():
    assert ChildRequestCreate(type="more_time").subject is None
    assert ChildRequestCreate(type="unblock", subject=" Hocmai.VN ").subject == "hocmai.vn"
    with pytest.raises(ValidationError):
        ChildRequestCreate(type="unblock")                                   # thiếu subject
    with pytest.raises(ValidationError):
        ChildRequestCreate(type="unblock", subject="https://hocmai.vn/bai-1")  # URL đầy đủ (NT2)
    with pytest.raises(ValidationError):
        ChildRequestCreate(type="more_time", message="x" * 201)
    with pytest.raises(ValidationError):
        ChildRequestCreate(type="hack_the_planet")


def test_14_nt6_school_and_hotline_domains_cannot_be_blocked():
    assert {"tongdai111.vn", "moet.gov.vn"} <= set(ALWAYS_ALLOW_DOMAINS)
    for d in ("csdl.moet.gov.vn", "tongdai111.vn"):                         # cả tên miền con
        with pytest.raises(ValueError):
            normalize_config(PolicyConfig(domains={"blacklist": [d]}))
    assert set(ALWAYS_ALLOW_DOMAINS) <= set(normalize_config(PolicyConfig())["domains"]["whitelist"])


def test_15_tokens_carry_role_and_session_version():
    parent_token, _ = create_parent_access_token(7, "admin", session_version=3)
    c = decode_token(parent_token, "access")
    assert c["role"] == "admin" and c["sv"] == 3 and c["sub"] == "7"
    cv_token, ttl = create_child_view_token(5)
    c = decode_token(cv_token, "access")
    assert c["role"] == "child-view" and c["sub"] == "5" and ttl == 12 * 3600


def test_16_child_audit_filter_hides_siblings():
    row = lambda **v: AuditLog(action="x", new_value=v)
    mine, devices = 1, {10, 11}
    assert _concerns_child(row(child_id=1), mine, devices)
    assert _concerns_child(row(child_id=None), mine, devices)               # policy chung của cả nhà
    assert not _concerns_child(row(child_id=2), mine, devices)              # của anh/chị/em
    assert _concerns_child(row(device_id=11), mine, devices)
    assert not _concerns_child(row(device_id=99), mine, devices)
    assert not _concerns_child(AuditLog(action="x"), mine, devices)         # không rõ đối tượng -> ẩn
