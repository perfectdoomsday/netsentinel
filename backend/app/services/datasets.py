import hashlib
import io
from pathlib import Path

import numpy as np
import pandas as pd
from fastapi import HTTPException, UploadFile
from sqlalchemy.orm import Session

from backend.app.core.config import settings
from backend.app.models.records import Dataset

SUPPORTED_FORMATS = {"csv", "xlsx", "xls", "json"}


def read_dataset_bytes(filename: str, content: bytes) -> pd.DataFrame:
    """Parse a bounded CSV, Excel or JSON upload into a dataframe."""
    extension = Path(filename).suffix.lower().lstrip(".")
    if extension not in SUPPORTED_FORMATS:
        raise HTTPException(status_code=415, detail="Supported formats are CSV, XLSX, XLS and JSON")
    if not content:
        raise HTTPException(status_code=400, detail="The uploaded file is empty")
    if len(content) > settings.max_upload_mb * 1024 * 1024:
        raise HTTPException(status_code=413, detail=f"Upload exceeds the {settings.max_upload_mb} MB limit")
    try:
        stream = io.BytesIO(content)
        if extension == "csv":
            df = pd.read_csv(stream, low_memory=False)
        elif extension in {"xlsx", "xls"}:
            df = pd.read_excel(stream)
        else:
            df = pd.read_json(stream)
    except (ValueError, UnicodeDecodeError, ImportError) as exc:
        raise HTTPException(status_code=400, detail=f"Could not parse the uploaded dataset: {exc}") from exc
    if df.empty:
        raise HTTPException(status_code=400, detail="The dataset contains no rows")
    if len(df) > settings.max_dataset_rows:
        raise HTTPException(
            status_code=413,
            detail=f"Dataset has {len(df):,} rows; limit is {settings.max_dataset_rows:,}",
        )
    if df.shape[1] > 200:
        raise HTTPException(status_code=400, detail="Dataset exceeds the 200-column safety limit")
    df.columns = [str(column).strip() for column in df.columns]
    if len(set(df.columns)) != len(df.columns):
        raise HTTPException(status_code=400, detail="Dataset contains duplicate column names after trimming whitespace")
    if any(not column for column in df.columns):
        raise HTTPException(status_code=400, detail="Dataset contains an empty column name")
    return df


async def read_upload(upload: UploadFile) -> tuple[pd.DataFrame, bytes, str]:
    filename = Path(upload.filename or "dataset.csv").name
    content = await upload.read(settings.max_upload_mb * 1024 * 1024 + 1)
    df = read_dataset_bytes(filename, content)
    return df, content, filename


def dataframe_profile(df: pd.DataFrame) -> dict:
    numeric_columns = [
        column for column in df.columns if pd.to_numeric(df[column], errors="coerce").notna().any()
    ]
    warnings = []
    if int(df.isna().sum().sum()) > 0:
        warnings.append("Missing values are present; the training pipeline imputes numeric features.")
    if int(df.duplicated().sum()) > 0:
        warnings.append("Duplicate rows are present and may affect model evaluation.")
    if not numeric_columns:
        warnings.append("No numeric columns were detected; ML training requires numeric features.")
    return {
        "rows": int(len(df)),
        "columns": [str(column) for column in df.columns],
        "numeric_columns": numeric_columns,
        "null_cells": int(df.isna().sum().sum()),
        "duplicate_rows": int(df.duplicated().sum()),
        "warnings": warnings,
    }


def create_dataset_record(db: Session, owner_id: int, filename: str, content: bytes, df: pd.DataFrame) -> Dataset:
    profile = dataframe_profile(df)
    dataset = Dataset(
        owner_id=owner_id,
        filename=filename[:255],
        file_format=Path(filename).suffix.lower().lstrip("."),
        file_size_bytes=len(content),
        sha256=hashlib.sha256(content).hexdigest(),
        row_count=profile["rows"],
        column_count=len(profile["columns"]),
        columns_json=profile["columns"],
        null_cells=profile["null_cells"],
        duplicate_rows=profile["duplicate_rows"],
    )
    db.add(dataset)
    db.flush()
    return dataset


def preview_records(df: pd.DataFrame, limit: int = 20) -> list[dict]:
    cleaned = df.head(limit).replace({np.nan: None})
    return cleaned.astype(object).where(pd.notna(cleaned), None).to_dict(orient="records")
