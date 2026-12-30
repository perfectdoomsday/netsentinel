from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class DatasetRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    filename: str
    file_format: str
    file_size_bytes: int
    sha256: str
    row_count: int
    column_count: int
    columns_json: list[str]
    null_cells: int
    duplicate_rows: int
    created_at: datetime


class DatasetInspectResponse(BaseModel):
    dataset: DatasetRead
    preview: list[dict[str, Any]]
    numeric_columns: list[str]
    warnings: list[str]


class ModelRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    algorithm: str
    target_column: str
    feature_columns_json: list[str]
    metrics_json: dict[str, Any]
    accuracy: float
    precision_score: float
    recall: float
    f1_score: float
    is_active: bool
    created_at: datetime


class TrainResponse(BaseModel):
    model: ModelRead
    dataset: DatasetRead
    training_rows: int
    test_rows: int


class DetectionRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    dataset_id: int | None
    pcap_capture_id: int | None = None
    model_id: int
    status: str
    total_flows: int
    malicious_flows: int
    benign_flows: int
    attack_distribution_json: dict[str, int]
    average_confidence: float
    duration_ms: int
    result_preview_json: list[dict[str, Any]]
    created_at: datetime


class DashboardSummary(BaseModel):
    total_scans: int
    total_flows: int
    malicious_flows: int
    benign_flows: int
    datasets: int
    models: int
    recent_runs: list[DetectionRead] = Field(default_factory=list)
    attack_distribution: dict[str, int] = Field(default_factory=dict)



class PcapCaptureRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    filename: str
    file_size_bytes: int
    sha256: str
    flow_count: int
    column_count: int
    columns_json: list[str]
    status: str
    created_at: datetime
