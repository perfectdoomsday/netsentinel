import csv
import io

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile
from fastapi.responses import StreamingResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.api.v1.models import get_model_for_scan
from backend.app.core.database import get_db
from backend.app.core.dependencies import get_current_user, require_roles
from backend.app.models.records import DetectionRun
from backend.app.models.user import User
from backend.app.repositories.records import list_detections, write_audit
from backend.app.schemas.data import DetectionRead
from backend.app.services.datasets import read_upload
from backend.app.services.intrusion import scan_dataframe

router = APIRouter(prefix="/detections", tags=["Detections"])


@router.post("/scan", status_code=201)
async def scan_traffic(
    request: Request,
    model_id: int | None = None,
    file: UploadFile = File(...),
    user: User = Depends(require_roles("Admin", "User")),
    db: Session = Depends(get_db),
):
    df, content, filename = await read_upload(file)
    model = get_model_for_scan(db, user, model_id)
    run, dataset = scan_dataframe(db, user.id, model, filename, content, df)
    write_audit(
        db,
        user.id,
        "traffic.scan",
        "detection_run",
        str(run.id),
        request.client.host if request.client else None,
        {"model_id": model.id, "total_flows": run.total_flows, "malicious_flows": run.malicious_flows},
    )
    db.commit()
    db.refresh(run)
    return {"run": DetectionRead.model_validate(run).model_dump(mode="json"), "dataset_id": dataset.id}


@router.get("")
def get_detection_history(
    limit: int = 50,
    offset: int = 0,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    items, total = list_detections(db, user.id, user.role == "Admin", min(max(limit, 1), 200), max(offset, 0))
    return {"items": [DetectionRead.model_validate(item).model_dump(mode="json") for item in items], "total": total, "limit": limit, "offset": offset}


@router.get("/export/csv")
def export_detections(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    statement = select(DetectionRun).order_by(DetectionRun.created_at.desc())
    if user.role != "Admin":
        statement = statement.where(DetectionRun.owner_id == user.id)
    runs = list(db.scalars(statement.limit(10_000)))
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["run_id", "created_at", "status", "total_flows", "malicious_flows", "benign_flows", "average_confidence", "duration_ms", "attack_distribution"])
    for run in runs:
        writer.writerow([run.id, run.created_at.isoformat(), run.status, run.total_flows, run.malicious_flows, run.benign_flows, run.average_confidence, run.duration_ms, run.attack_distribution_json])
    output.seek(0)
    return StreamingResponse(
        iter([output.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=netsentinel-detection-history.csv"},
    )


@router.get("/{run_id}", response_model=DetectionRead)
def get_detection(
    run_id: int,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    run = db.get(DetectionRun, run_id)
    if not run or (run.owner_id != user.id and user.role != "Admin"):
        raise HTTPException(status_code=404, detail="Detection run not found")
    return run


