from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.app.models.records import AuditLog, Dataset, DetectionRun, ModelArtifact


def scoped_statement(model, user_id: int, is_admin: bool):
    statement = select(model)
    if not is_admin:
        statement = statement.where(model.owner_id == user_id)
    return statement


def list_datasets(db: Session, user_id: int, is_admin: bool, limit: int, offset: int):
    statement = scoped_statement(Dataset, user_id, is_admin)
    total_statement = select(func.count()).select_from(Dataset)
    if not is_admin:
        total_statement = total_statement.where(Dataset.owner_id == user_id)
    total = db.scalar(total_statement) or 0
    items = list(db.scalars(statement.order_by(Dataset.created_at.desc()).limit(limit).offset(offset)))
    return items, total


def list_models(db: Session, user_id: int, is_admin: bool, limit: int, offset: int):
    statement = scoped_statement(ModelArtifact, user_id, is_admin)
    total_statement = select(func.count()).select_from(ModelArtifact)
    if not is_admin:
        total_statement = total_statement.where(ModelArtifact.owner_id == user_id)
    total = db.scalar(total_statement) or 0
    items = list(db.scalars(statement.order_by(ModelArtifact.created_at.desc()).limit(limit).offset(offset)))
    return items, total


def list_detections(db: Session, user_id: int, is_admin: bool, limit: int, offset: int):
    statement = scoped_statement(DetectionRun, user_id, is_admin)
    total_statement = select(func.count()).select_from(DetectionRun)
    if not is_admin:
        total_statement = total_statement.where(DetectionRun.owner_id == user_id)
    total = db.scalar(total_statement) or 0
    items = list(db.scalars(statement.order_by(DetectionRun.created_at.desc()).limit(limit).offset(offset)))
    return items, total


def write_audit(
    db: Session,
    actor_id: int | None,
    action: str,
    resource_type: str,
    resource_id: str | None = None,
    ip_address: str | None = None,
    details: dict | None = None,
) -> None:
    db.add(
        AuditLog(
            actor_id=actor_id,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            ip_address=ip_address,
            details_json=details or {},
        )
    )
