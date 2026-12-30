"""PCAP capture endpoints backed by local server storage."""
import uuid
from pathlib import Path

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.api.v1.models import get_model_for_scan
from backend.app.core.database import get_db
from backend.app.core.dependencies import get_current_user, require_roles
from backend.app.models.records import DetectionRun, PcapCapture
from backend.app.models.user import User
from backend.app.repositories.records import write_audit
from backend.app.schemas.data import DetectionRead, PcapCaptureRead
from backend.app.services.intrusion import scan_pcap_capture
from backend.app.services.pcap import (
    extract_pcap_to_csv,
    remove_capture_files,
    storage_root,
    store_pcap_upload,
)

router = APIRouter(prefix="/pcap", tags=["PCAP Captures"])


def _owned_capture(db: Session, user: User, capture_id: int) -> PcapCapture:
    capture = db.get(PcapCapture, capture_id)
    if not capture or (capture.owner_id != user.id and user.role != "Admin"):
        raise HTTPException(status_code=404, detail="PCAP capture not found")
    return capture


@router.post("/process", response_model=PcapCaptureRead, status_code=201)
async def process_capture(
    request: Request,
    file: UploadFile = File(...),
    user: User = Depends(require_roles("Admin", "User")),
    db: Session = Depends(get_db),
):
    capture_key = uuid.uuid4().hex
    raw_path: Path | None = None
    flows_path: Path | None = None
    try:
        raw_path, filename, file_size, digest = await store_pcap_upload(file, user.id, capture_key)
        flows_dir = storage_root() / "processed" / str(user.id)
        flows_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        flows_path = flows_dir / f"{capture_key}.flows.csv"
        flow_count, columns = await run_in_threadpool(extract_pcap_to_csv, raw_path, flows_path)

        capture = PcapCapture(
            owner_id=user.id,
            filename=filename[:255],
            raw_path=str(raw_path),
            flows_path=str(flows_path),
            file_size_bytes=file_size,
            sha256=digest,
            flow_count=flow_count,
            column_count=len(columns),
            columns_json=columns,
            status="Processed",
        )
        db.add(capture)
        db.flush()
        write_audit(
            db,
            user.id,
            "pcap.process",
            "pcap_capture",
            str(capture.id),
            request.client.host if request.client else None,
            {"filename": filename, "bytes": file_size, "flows": flow_count},
        )
        db.commit()
        db.refresh(capture)
        return capture
    except Exception:
        db.rollback()
        if raw_path is not None:
            remove_capture_files(raw_path, flows_path or raw_path)
        raise
    finally:
        await file.close()


@router.get("")
def list_captures(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    statement = select(PcapCapture).order_by(PcapCapture.created_at.desc())
    if user.role != "Admin":
        statement = statement.where(PcapCapture.owner_id == user.id)
    items = list(db.scalars(statement.limit(200)))
    return {"items": [PcapCaptureRead.model_validate(item).model_dump(mode="json") for item in items]}


@router.get("/{capture_id}/flows")
def download_flows(
    capture_id: int,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    capture = _owned_capture(db, user, capture_id)
    flows_path = Path(capture.flows_path).resolve()
    if not flows_path.is_file() or not flows_path.is_relative_to(storage_root()):
        raise HTTPException(status_code=404, detail="Processed flow file is unavailable")
    safe_stem = Path(capture.filename).stem.replace(" ", "_")
    return FileResponse(flows_path, media_type="text/csv", filename=f"{safe_stem}.flows.csv")


@router.post("/{capture_id}/scan", status_code=201)
def scan_capture(
    capture_id: int,
    request: Request,
    model_id: int | None = None,
    user: User = Depends(require_roles("Admin", "User")),
    db: Session = Depends(get_db),
):
    capture = _owned_capture(db, user, capture_id)
    model = get_model_for_scan(db, user, model_id)
    run, dataset = scan_pcap_capture(db, user.id, model, capture)
    write_audit(
        db,
        user.id,
        "pcap.scan",
        "detection_run",
        str(run.id),
        request.client.host if request.client else None,
        {"capture_id": capture.id, "model_id": model.id, "total_flows": run.total_flows},
    )
    db.commit()
    db.refresh(run)
    return {"run": DetectionRead.model_validate(run).model_dump(mode="json"), "dataset_id": dataset.id}


@router.delete("/{capture_id}", status_code=204)
def delete_capture(
    capture_id: int,
    request: Request,
    user: User = Depends(require_roles("Admin", "User")),
    db: Session = Depends(get_db),
):
    capture = _owned_capture(db, user, capture_id)
    raw_path, flows_path = capture.raw_path, capture.flows_path
    db.query(DetectionRun).filter(DetectionRun.pcap_capture_id == capture.id).update(
        {"pcap_capture_id": None}
    )
    write_audit(
        db,
        user.id,
        "pcap.delete",
        "pcap_capture",
        str(capture.id),
        request.client.host if request.client else None,
        {"filename": capture.filename},
    )
    db.delete(capture)
    db.commit()
    remove_capture_files(raw_path, flows_path)
    return None
