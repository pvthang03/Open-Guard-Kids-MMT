"""NT3 — API yêu cầu của trẻ ('Xin thêm giờ', 'Em nghĩ trang này bị chặn nhầm').

Phía trẻ (token device hoặc child-view):  POST /requests, GET /requests/device/{device_id}
Phía phụ huynh:                           GET /requests, POST /requests/{id}/decision
"""
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.orm import Session

from core.deps import authorize_device_access, get_child_side_device, get_current_parent
from core.ratelimit import client_ip, limiter
from database import get_db
from models import Device, Parent
from schemas import ChildRequestCreate, ChildRequestOut, RequestDecision, RequestDecisionResult
from services import commands as cmd_svc
from services import requests as req_svc
from services.audit import write_audit
from services.policy import devices_affected
from services.ws_manager import manager

router = APIRouter(tags=["requests"])

CHILD_REQUEST_LIMIT_PER_HOUR = 20


@router.post("/requests", response_model=ChildRequestOut, status_code=status.HTTP_201_CREATED)
def create_child_request(body: ChildRequestCreate, request: Request,
                         device: Device = Depends(get_child_side_device), db: Session = Depends(get_db)):
    """Trẻ gửi yêu cầu từ Tray UI. Giới hạn: tối đa N yêu cầu đang chờ/thiết bị và 20 yêu cầu/giờ —
    chống 'spam' phụ huynh (kịch bản 'chính trẻ là người tấn công' trong THREATMODEL)."""
    wait = limiter.check("child_request", f"device:{device.id}", CHILD_REQUEST_LIMIT_PER_HOUR, 3600)
    if wait is not None:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Em đã gửi nhiều yêu cầu rồi, hãy chờ bố mẹ trả lời nhé",
                            headers={"Retry-After": str(wait)})
    try:
        req = req_svc.create_request(db, device, body)
    except req_svc.TooManyPending:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS,
                            "Em đang có nhiều yêu cầu chờ bố mẹ trả lời, hãy chờ một chút nhé")
    write_audit(db, user_id=device.child.parent_id, actor_type="device", action="request.create",
                ip_address=client_ip(request),
                new_value={"request_id": req.id, "device_id": device.id, "child_id": device.child_id,
                           "type": req.type, "subject": req.subject})
    db.commit()
    return req


@router.get("/requests/device/{device_id}", response_model=list[ChildRequestOut])
def list_requests_for_child(device: Device = Depends(authorize_device_access), db: Session = Depends(get_db),
                            limit: int = Query(50, ge=1, le=200)):
    """Trẻ xem trạng thái các yêu cầu của mình và lời phản hồi của phụ huynh."""
    return req_svc.list_for_child(db, device.child_id, limit)


@router.get("/requests", response_model=list[ChildRequestOut])
def list_requests_for_parent(parent: Parent = Depends(get_current_parent), db: Session = Depends(get_db),
                             status_filter: Literal["pending", "approved", "denied"] | None = Query(None, alias="status"),
                             child_id: int | None = Query(None),
                             limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)):
    return req_svc.list_for_parent(db, parent.id, status_filter, child_id, limit, offset)


@router.post("/requests/{request_id}/decision", response_model=RequestDecisionResult)
async def decide_request(request_id: int, body: RequestDecision, request: Request,
                         parent: Parent = Depends(get_current_parent), db: Session = Depends(get_db)):
    req = req_svc.get_owned_request(db, parent.id, request_id)
    if req is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không tìm thấy yêu cầu")
    try:
        req, cmd, policy = req_svc.decide(db, parent.id, req, body, client_ip(request))
        db.commit()
    except req_svc.AlreadyDecided:
        raise HTTPException(status.HTTP_409_CONFLICT, "Yêu cầu này đã được phản hồi")

    # Thông báo thời gian thực (best-effort; dự phòng: heartbeat + GET /requests/device/{id})
    await manager.send(req.device_id, req_svc.decided_message(req))
    if cmd is not None:
        await manager.send(cmd.device_id, cmd_svc.command_message(cmd))
    if policy is not None:
        for device_id in devices_affected(db, policy):
            await manager.send(device_id, {"type": "policy_updated", "version": policy.version})
    return RequestDecisionResult(request=ChildRequestOut.model_validate(req),
                                 command_id=cmd.id if cmd else None,
                                 policy_version=policy.version if policy else None)
