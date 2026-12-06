from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.core.database import get_db
from backend.app.core.dependencies import require_roles
from backend.app.models.records import AuditLog
from backend.app.models.user import User
from backend.app.repositories.records import write_audit
from backend.app.repositories.users import list_users
from backend.app.schemas.auth import UserAdminUpdate, UserRead

router = APIRouter(prefix="/admin", tags=["Administration"])


@router.get("/users")
def get_users(
    limit: int = 50,
    offset: int = 0,
    _: User = Depends(require_roles("Admin")),
    db: Session = Depends(get_db),
):
    items, total = list_users(db, min(max(limit, 1), 200), max(offset, 0))
    return {"items": [UserRead.model_validate(item).model_dump(mode="json") for item in items], "total": total}


@router.patch("/users/{user_id}", response_model=UserRead)
def update_user(
    user_id: int,
    payload: UserAdminUpdate,
    request: Request,
    admin: User = Depends(require_roles("Admin")),
    db: Session = Depends(get_db),
):
    target = db.get(User, user_id)
    if not target:
        raise HTTPException(status_code=404, detail="User not found")
    if target.id == admin.id and payload.is_active is False:
        raise HTTPException(status_code=400, detail="You cannot deactivate your own administrator account")
    updates = payload.model_dump(exclude_unset=True)
    for key, value in updates.items():
        setattr(target, key, value)
    write_audit(
        db,
        admin.id,
        "admin.user.update",
        "user",
        str(target.id),
        request.client.host if request.client else None,
        updates,
    )
    db.commit()
    db.refresh(target)
    return target


@router.get("/audit-logs")
def get_audit_logs(
    limit: int = 100,
    offset: int = 0,
    _: User = Depends(require_roles("Admin")),
    db: Session = Depends(get_db),
):
    limit = min(max(limit, 1), 500)
    offset = max(offset, 0)
    query = select(AuditLog).order_by(AuditLog.created_at.desc()).limit(limit).offset(offset)
    items = list(db.scalars(query))
    return {
        "items": [
            {
                "id": item.id,
                "actor_id": item.actor_id,
                "action": item.action,
                "resource_type": item.resource_type,
                "resource_id": item.resource_id,
                "ip_address": item.ip_address,
                "details": item.details_json,
                "created_at": item.created_at.isoformat(),
            }
            for item in items
        ],
        "limit": limit,
        "offset": offset,
    }
