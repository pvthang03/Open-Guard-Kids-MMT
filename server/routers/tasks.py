"""F1 CÓ THÌ TỐT — Nhiệm vụ thưởng giờ.

Phía phụ huynh:  POST /tasks · GET /tasks · POST /tasks/{id}/reward · DELETE /tasks/{id}
Phía trẻ (token device hoặc child-view): GET /tasks/device/{device_id} · POST /tasks/{id}/claim

Thưởng giờ dùng lại lệnh ADD_TIME_15M có sẵn (reward_minutes / 15 lệnh cho mỗi máy đang hoạt động của trẻ) nên
Agent không cần giao thức mới: lệnh đi qua WebSocket < 5 s, dự phòng heartbeat. Mọi bước ghi AuditLog và trẻ
xem được trong "Bố mẹ thay đổi gì?" (NT5).
"""
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from core.clock import utcnow
from core.deps import authorize_device_access, get_child_side_device, get_current_parent
from core.ratelimit import client_ip, limiter
from database import get_db
from models import Child, Device, Parent, Task
from schemas import TaskCreate, TaskOut, TaskRewardResult
from services import commands as cmd_svc
from services.audit import write_audit
from services.devices import get_owned_child
from services.ws_manager import manager

router = APIRouter(tags=["tasks"])

MAX_OPEN_TASKS_PER_CHILD = 20
_NOT_FOUND = HTTPException(status.HTTP_404_NOT_FOUND, "Không tìm thấy nhiệm vụ")


def _owned_task(db: Session, parent_id: int, task_id: int) -> Task | None:
    """Chống IDOR ở tầng truy vấn: JOIN Child.parent_id == phụ huynh đang đăng nhập."""
    return db.scalar(select(Task).join(Child, Task.child_id == Child.id)
                     .where(Task.id == task_id, Child.parent_id == parent_id))


@router.post("/tasks", response_model=TaskOut, status_code=status.HTTP_201_CREATED)
def create_task(body: TaskCreate, request: Request, parent: Parent = Depends(get_current_parent),
                db: Session = Depends(get_db)):
    child = get_owned_child(db, parent.id, body.child_id)
    if child is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không tìm thấy hồ sơ trẻ")
    open_count = len(db.scalars(select(Task.id).where(Task.child_id == child.id,
                                                      Task.status.in_(("open", "claimed")))).all())
    if open_count >= MAX_OPEN_TASKS_PER_CHILD:
        raise HTTPException(status.HTTP_409_CONFLICT, "Con đang có quá nhiều nhiệm vụ chưa xong")
    task = Task(child_id=child.id, title=body.title, reward_minutes=body.reward_minutes, status="open",
                created_at=utcnow())
    db.add(task)
    db.flush()
    write_audit(db, user_id=parent.id, action="task.create", ip_address=client_ip(request),
                new_value={"task_id": task.id, "child_id": child.id, "title": task.title,
                           "reward_minutes": task.reward_minutes})
    db.commit()
    return task


@router.get("/tasks", response_model=list[TaskOut])
def list_tasks(parent: Parent = Depends(get_current_parent), db: Session = Depends(get_db),
               child_id: int | None = Query(None), limit: int = Query(50, ge=1, le=200)):
    q = select(Task).join(Child, Task.child_id == Child.id).where(Child.parent_id == parent.id)
    if child_id is not None:
        q = q.where(Task.child_id == child_id)
    return db.scalars(q.order_by(Task.id.desc()).limit(limit)).all()


@router.post("/tasks/{task_id}/reward", response_model=TaskRewardResult)
async def reward_task(task_id: int, request: Request, parent: Parent = Depends(get_current_parent),
                      db: Session = Depends(get_db)):
    """Phụ huynh xác nhận con đã hoàn thành -> cộng giờ cho mọi máy đang hoạt động của con."""
    task = _owned_task(db, parent.id, task_id)
    if task is None:
        raise _NOT_FOUND
    if task.status not in ("open", "claimed"):
        raise HTTPException(status.HTTP_409_CONFLICT, "Nhiệm vụ này đã được thưởng hoặc đã hủy")
    devices = db.scalars(select(Device).where(Device.child_id == task.child_id, Device.is_active.is_(True))).all()
    commands = [cmd_svc.create_command(db, d.id, "ADD_TIME_15M", parent.id)
                for d in devices for _ in range(task.reward_minutes // 15)]
    old = task.status
    task.status, task.rewarded_at = "rewarded", utcnow()
    write_audit(db, user_id=parent.id, action="task.reward", ip_address=client_ip(request),
                old_value={"status": old},
                new_value={"task_id": task.id, "child_id": task.child_id, "title": task.title,
                           "reward_minutes": task.reward_minutes, "command_ids": [c.id for c in commands]})
    db.commit()
    for d in devices:
        await manager.send(d.id, {"type": "task_rewarded",
                                  "task": {"id": task.id, "title": task.title, "reward_minutes": task.reward_minutes}})
    for cmd in commands:
        await manager.send(cmd.device_id, cmd_svc.command_message(cmd))
    return TaskRewardResult.model_validate(task).model_copy(update={"command_ids": [c.id for c in commands]})


@router.delete("/tasks/{task_id}", response_model=TaskOut)
def cancel_task(task_id: int, request: Request, parent: Parent = Depends(get_current_parent),
                db: Session = Depends(get_db)):
    task = _owned_task(db, parent.id, task_id)
    if task is None:
        raise _NOT_FOUND
    if task.status not in ("open", "claimed"):
        raise HTTPException(status.HTTP_409_CONFLICT, "Nhiệm vụ này đã được thưởng hoặc đã hủy")
    old = task.status
    task.status = "cancelled"
    write_audit(db, user_id=parent.id, action="task.cancel", ip_address=client_ip(request), old_value={"status": old},
                new_value={"task_id": task.id, "child_id": task.child_id, "title": task.title})
    db.commit()
    return task


# ───────────── Phía trẻ ─────────────
@router.get("/tasks/device/{device_id}", response_model=list[TaskOut])
def list_tasks_for_child(device: Device = Depends(authorize_device_access), db: Session = Depends(get_db),
                         limit: int = Query(30, ge=1, le=100)):
    return db.scalars(select(Task).where(Task.child_id == device.child_id, Task.status != "cancelled")
                      .order_by(Task.id.desc()).limit(limit)).all()


@router.post("/tasks/{task_id}/claim", response_model=TaskOut)
async def claim_task(task_id: int, request: Request, device: Device = Depends(get_child_side_device),
                     db: Session = Depends(get_db)):
    """Trẻ bấm 'Em đã làm xong'. Chỉ đánh dấu chờ duyệt, KHÔNG tự cộng giờ (phụ huynh mới quyết)."""
    wait = limiter.check("task_claim", f"device:{device.id}", 30, 3600)
    if wait is not None:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Em thao tác nhiều quá, chờ một chút nhé",
                            headers={"Retry-After": str(wait)})
    task = db.get(Task, task_id)
    if task is None or task.child_id != device.child_id:      # không phân biệt 'không có' với 'của em khác'
        raise _NOT_FOUND
    if task.status != "open":
        raise HTTPException(status.HTTP_409_CONFLICT, "Nhiệm vụ này không còn chờ em báo xong")
    task.status, task.claimed_at = "claimed", utcnow()
    write_audit(db, user_id=device.child.parent_id, actor_type="device", action="task.claim",
                ip_address=client_ip(request),
                new_value={"task_id": task.id, "child_id": task.child_id, "device_id": device.id, "title": task.title})
    db.commit()
    return task
