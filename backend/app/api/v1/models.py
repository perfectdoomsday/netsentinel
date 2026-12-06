from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.core.database import get_db
from backend.app.core.dependencies import get_current_user, require_roles
from backend.app.models.records import ModelArtifact
from backend.app.models.user import User
from backend.app.repositories.records import list_models, write_audit
from backend.app.schemas.data import ModelRead, TrainResponse
from backend.app.services.datasets import read_upload
from backend.app.services.intrusion import train_classifier

router = APIRouter(prefix="/models", tags=["ML Models"])


@router.post("/train", response_model=TrainResponse, status_code=201)
async def train_model(
    request: Request,
    label_column: str = Form(..., min_length=1, max_length=120),
    model_name: str | None = Form(default=None, max_length=120),
    file: UploadFile = File(...),
    user: User = Depends(require_roles("Admin", "User")),
    db: Session = Depends(get_db),
):
    df, content, filename = await read_upload(file)
    model, dataset, training_rows, test_rows, _ = train_classifier(
        db, user.id, filename, content, df, label_column.strip(), model_name
    )
    write_audit(
        db,
        user.id,
        "model.train",
        "model",
        str(model.id),
        request.client.host if request.client else None,
        {"algorithm": model.algorithm, "dataset_id": dataset.id, "f1": model.f1_score},
    )
    db.commit()
    db.refresh(model)
    db.refresh(dataset)
    return TrainResponse(model=model, dataset=dataset, training_rows=training_rows, test_rows=test_rows)


@router.get("")
def get_models(
    limit: int = 50,
    offset: int = 0,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    items, total = list_models(db, user.id, user.role == "Admin", min(max(limit, 1), 200), max(offset, 0))
    return {"items": [ModelRead.model_validate(item).model_dump(mode="json") for item in items], "total": total, "limit": limit, "offset": offset}


@router.patch("/{model_id}/activate", response_model=ModelRead)
def activate_model(
    model_id: int,
    request: Request,
    user: User = Depends(require_roles("Admin", "User")),
    db: Session = Depends(get_db),
):
    model = db.get(ModelArtifact, model_id)
    if not model or (model.owner_id != user.id and user.role != "Admin"):
        raise HTTPException(status_code=404, detail="Model not found")
    db.query(ModelArtifact).filter(ModelArtifact.owner_id == model.owner_id).update({"is_active": False})
    model.is_active = True
    write_audit(db, user.id, "model.activate", "model", str(model.id), request.client.host if request.client else None)
    db.commit()
    db.refresh(model)
    return model


def get_model_for_scan(db: Session, user: User, model_id: int | None) -> ModelArtifact:
    if model_id is not None:
        model = db.get(ModelArtifact, model_id)
        if not model or (model.owner_id != user.id and user.role != "Admin"):
            raise HTTPException(status_code=404, detail="Model not found")
        return model
    statement = select(ModelArtifact).where(ModelArtifact.is_active.is_(True))
    if user.role != "Admin":
        statement = statement.where(ModelArtifact.owner_id == user.id)
    model = db.scalar(statement.order_by(ModelArtifact.created_at.desc()))
    if not model:
        raise HTTPException(status_code=404, detail="No active model found. Train a model first.")
    return model
