"""F3 — Báo cáo hoạt động.

  GET /reports/children/{child_id}             dashboard phụ huynh (mặc định 7 ngày)
  GET /reports/children/{child_id}/export.csv  xuất báo cáo tuần ra CSV
  GET /reports/device/{device_id}              màn hình 'Hôm nay em đã dùng gì' (mặc định 1 ngày) —
                                               CÙNG bộ số liệu với phụ huynh (NT5)
"""
from datetime import date

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import Response
from sqlalchemy.orm import Session

from core.deps import authorize_device_access, get_current_parent
from core.ratelimit import client_ip
from database import get_db
from models import Device, Parent
from schemas import ReportOut
from services.audit import write_audit
from services.devices import get_owned_child
from services.reports import DEFAULT_TZ_OFFSET_MIN, build_report, export_csv

router = APIRouter(prefix="/reports", tags=["reports"])

Days = Query(7, ge=1, le=90, description="Số ngày gần nhất (gồm hôm nay), tối đa = thời hạn lưu 90 ngày")
TzOffset = Query(DEFAULT_TZ_OFFSET_MIN, ge=-720, le=840, description="Lệch múi giờ (phút), VN = 420")


@router.get("/children/{child_id}", response_model=ReportOut)
def child_report(child_id: int, days: int = Days, tz_offset_minutes: int = TzOffset,
                 parent: Parent = Depends(get_current_parent), db: Session = Depends(get_db)):
    child = get_owned_child(db, parent.id, child_id)
    if child is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không tìm thấy hồ sơ trẻ")
    return build_report(db, child, days, tz_offset_minutes)


@router.get("/children/{child_id}/export.csv", response_class=Response,
            responses={200: {"content": {"text/csv": {}}}})
def child_report_csv(child_id: int, request: Request, days: int = Days, tz_offset_minutes: int = TzOffset,
                     parent: Parent = Depends(get_current_parent), db: Session = Depends(get_db)):
    child = get_owned_child(db, parent.id, child_id)
    if child is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không tìm thấy hồ sơ trẻ")
    body = export_csv(db, child, days, tz_offset_minutes)
    # Xuất dữ liệu cá nhân của trẻ ra khỏi hệ thống -> ghi nhật ký
    write_audit(db, user_id=parent.id, action="report.export", ip_address=client_ip(request),
                new_value={"child_id": child.id, "days": days, "format": "csv"})
    db.commit()
    filename = f"openguard-report-child{child.id}-{date.today().isoformat()}.csv"
    return Response(content=body, media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@router.get("/device/{device_id}", response_model=ReportOut)
def device_child_report(days: int = Query(1, ge=1, le=90), tz_offset_minutes: int = TzOffset,
                        device: Device = Depends(authorize_device_access), db: Session = Depends(get_db)):
    """NT5 — trẻ xem cùng bộ báo cáo mà phụ huynh xem (của chính mình, mọi máy của mình)."""
    return build_report(db, device.child, days, tz_offset_minutes)
