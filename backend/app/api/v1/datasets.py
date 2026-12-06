from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile
from sqlalchemy.orm import Session

from backend.app.core.database import get_db
from backend.app.core.dependencies import get_current_user, require_roles
from backend.app.models.records import Dataset
from backend.app.models.user import User
from backend.app.repositories.records import list_datasets, write_audit
from backend.app.schemas.data import DatasetInspectResponse, DatasetRead
from backend.app.services.datasets import (
    create_dataset_record,
    dataframe_profile,
    preview_records,
    read_upload,
)

router = APIRouter(prefix="/datasets", tags=["Datasets"])


@router.post("/inspect", response_model=DatasetInspectResponse, status_code=201)
async def inspect_dataset(
    request: Request,
    file: UploadFile = File(...),
    user: User = Depends(require_roles("Admin", "User")),
    db: Session = Depends(get_db),
):
    df, content, filename = await read_upload(file)
    profile = dataframe_profile(df)
    dataset = create_dataset_record(db, user.id, filename, content, df)
    write_audit(
        db,
        user.id,
        "dataset.inspect",
        "dataset",
        str(dataset.id),
        request.client.host if request.client else None,
        {"filename": filename, "rows": profile["rows"], "columns": len(profile["columns"])},
    )
    db.commit()
    db.refresh(dataset)
    return DatasetInspectResponse(
        dataset=dataset,
        preview=preview_records(df),
        numeric_columns=profile["numeric_columns"],
        warnings=profile["warnings"],
    )


@router.get("")
def get_datasets(
    limit: int = 50,
    offset: int = 0,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    limit = min(max(limit, 1), 200)
    offset = max(offset, 0)
    items, total = list_datasets(db, user.id, user.role == "Admin", limit, offset)
    return {"items": [DatasetRead.model_validate(item).model_dump(mode="json") for item in items], "total": total, "limit": limit, "offset": offset}


@router.delete("/{dataset_id}", status_code=204)
def delete_dataset(
    dataset_id: int,
    request: Request,
    user: User = Depends(require_roles("Admin", "User")),
    db: Session = Depends(get_db),
):
    dataset = db.get(Dataset, dataset_id)
    if not dataset or (dataset.owner_id != user.id and user.role != "Admin"):
        raise HTTPException(status_code=404, detail="Dataset not found")
    write_audit(db, user.id, "dataset.delete", "dataset", str(dataset_id), request.client.host if request.client else None)
    db.delete(dataset)
    db.commit()
    return None
