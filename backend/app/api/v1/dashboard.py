from collections import Counter

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.app.core.database import get_db
from backend.app.core.dependencies import get_current_user
from backend.app.models.records import Dataset, DetectionRun, ModelArtifact
from backend.app.models.user import User
from backend.app.schemas.data import DashboardSummary, DetectionRead

router = APIRouter(prefix="/dashboard", tags=["Dashboard"])


@router.get("/summary", response_model=DashboardSummary)
def get_summary(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    owner_filter = [] if user.role == "Admin" else [DetectionRun.owner_id == user.id]
    dataset_filter = [] if user.role == "Admin" else [Dataset.owner_id == user.id]
    model_filter = [] if user.role == "Admin" else [ModelArtifact.owner_id == user.id]

    total_scans = db.scalar(select(func.count(DetectionRun.id)).where(*owner_filter)) or 0
    total_flows = db.scalar(select(func.coalesce(func.sum(DetectionRun.total_flows), 0)).where(*owner_filter)) or 0
    malicious = db.scalar(select(func.coalesce(func.sum(DetectionRun.malicious_flows), 0)).where(*owner_filter)) or 0
    benign = db.scalar(select(func.coalesce(func.sum(DetectionRun.benign_flows), 0)).where(*owner_filter)) or 0
    datasets = db.scalar(select(func.count(Dataset.id)).where(*dataset_filter)) or 0
    models = db.scalar(select(func.count(ModelArtifact.id)).where(*model_filter)) or 0
    statement = select(DetectionRun).where(*owner_filter).order_by(DetectionRun.created_at.desc()).limit(8)
    recent = list(db.scalars(statement))
    distribution = Counter()
    for run in recent:
        distribution.update(run.attack_distribution_json or {})
    return DashboardSummary(
        total_scans=int(total_scans),
        total_flows=int(total_flows),
        malicious_flows=int(malicious),
        benign_flows=int(benign),
        datasets=int(datasets),
        models=int(models),
        recent_runs=[DetectionRead.model_validate(item) for item in recent],
        attack_distribution=dict(distribution),
    )
