import pickle
import time
from collections import Counter

import numpy as np
import pandas as pd
from fastapi import HTTPException
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import accuracy_score, classification_report, precision_recall_fscore_support
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sqlalchemy.orm import Session

from backend.app.models.records import DetectionRun, ModelArtifact
from backend.app.services.datasets import create_dataset_record

BENIGN_LABELS = {"benign", "normal", "normal traffic", "benign traffic", "clean", "0", "false", "safe"}


def _numeric_features(df: pd.DataFrame, target_column: str | None = None) -> pd.DataFrame:
    candidates = df.drop(columns=[target_column], errors="ignore")
    numeric = candidates.apply(lambda column: pd.to_numeric(column, errors="coerce"))
    usable = [column for column in numeric.columns if numeric[column].notna().any()]
    if not usable:
        raise HTTPException(status_code=422, detail="No numeric feature columns found in the dataset")
    return numeric[usable].replace([np.inf, -np.inf], np.nan)


def _classification_metrics(y_true, y_pred) -> dict:
    labels = sorted(set(map(str, y_true)) | set(map(str, y_pred)))
    report = classification_report(
        y_true,
        y_pred,
        output_dict=True,
        zero_division=0,
    )
    precision, recall, f1, _ = precision_recall_fscore_support(
        y_true, y_pred, average="weighted", zero_division=0
    )
    per_class = {}
    for label in labels:
        values = report.get(label, {})
        if isinstance(values, dict):
            per_class[label] = {
                "precision": round(float(values.get("precision", 0)), 4),
                "recall": round(float(values.get("recall", 0)), 4),
                "f1": round(float(values.get("f1-score", 0)), 4),
                "support": int(values.get("support", 0)),
            }
    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision), 4),
        "recall": round(float(recall), 4),
        "f1": round(float(f1), 4),
        "per_class": per_class,
    }


def train_classifier(
    db: Session,
    owner_id: int,
    filename: str,
    content: bytes,
    df: pd.DataFrame,
    target_column: str,
    model_name: str | None = None,
) -> tuple[ModelArtifact, object, int, int, object]:
    if target_column not in df.columns:
        raise HTTPException(status_code=422, detail=f"Label column '{target_column}' does not exist")
    clean = df.dropna(subset=[target_column]).copy()
    clean[target_column] = clean[target_column].astype(str).str.strip()
    clean = clean.loc[clean[target_column] != ""].copy()
    if len(clean) < 20:
        raise HTTPException(status_code=422, detail="At least 20 labelled rows are required for training")
    y = clean[target_column]
    if y.nunique() < 2:
        raise HTTPException(status_code=422, detail="The label column must contain at least two classes")
    features = _numeric_features(clean, target_column)
    if len(features.columns) > 150:
        raise HTTPException(status_code=422, detail="Training is limited to 150 numeric features")
    counts = y.value_counts()
    stratify = y if counts.min() >= 2 and len(clean) >= 40 else None
    try:
        x_train, x_test, y_train, y_test = train_test_split(
            features, y, test_size=0.25, random_state=42, stratify=stratify
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=f"Unable to split dataset for evaluation: {exc}") from exc

    pipeline = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="median", keep_empty_features=True)),
            ("scaler", StandardScaler()),
            (
                "classifier",
                RandomForestClassifier(
                    n_estimators=180,
                    max_depth=24,
                    min_samples_leaf=2,
                    class_weight="balanced_subsample",
                    random_state=42,
                    n_jobs=-1,
                ),
            ),
        ]
    )
    try:
        pipeline.fit(x_train, y_train)
        predictions = pipeline.predict(x_test)
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=422, detail=f"Model training failed: {exc}") from exc
    metrics = _classification_metrics(y_test, predictions)
    report = metrics.copy()
    importances = pipeline.named_steps["classifier"].feature_importances_
    report["top_features"] = [
        {"feature": name, "importance": round(float(value), 5)}
        for name, value in sorted(
            zip(features.columns, importances, strict=False), key=lambda item: item[1], reverse=True
        )[:15]
    ]
    dataset = create_dataset_record(db, owner_id, filename, content, df)
    # Pickle is generated internally and only deserialized by this service; uploads are never unpickled.
    artifact = pickle.dumps(pipeline, protocol=pickle.HIGHEST_PROTOCOL)
    model = ModelArtifact(
        owner_id=owner_id,
        name=(model_name or f"RF-{target_column}-{int(time.time())}")[:120],
        algorithm="RandomForestClassifier",
        target_column=target_column,
        feature_columns_json=list(features.columns),
        metrics_json=report,
        accuracy=metrics["accuracy"],
        precision_score=metrics["precision"],
        recall=metrics["recall"],
        f1_score=metrics["f1"],
        artifact_blob=artifact,
        is_active=True,
    )
    db.query(ModelArtifact).filter(ModelArtifact.owner_id == owner_id).update({"is_active": False})
    db.add(model)
    db.flush()
    return model, dataset, len(x_train), len(x_test), pipeline


def is_benign(label: object) -> bool:
    return str(label).strip().lower() in BENIGN_LABELS


def scan_dataframe(
    db: Session,
    owner_id: int,
    model: ModelArtifact,
    filename: str,
    content: bytes,
    df: pd.DataFrame,
) -> tuple[DetectionRun, object]:
    started = time.perf_counter()
    try:
        pipeline = pickle.loads(model.artifact_blob)
    except Exception as exc:  # corrupted server-side artifact
        raise HTTPException(status_code=500, detail="Stored model artifact could not be loaded") from exc
    feature_names = model.feature_columns_json
    matrix = df.drop(columns=[model.target_column], errors="ignore").copy()
    for name in feature_names:
        if name not in matrix.columns:
            matrix[name] = np.nan
    matrix = matrix[feature_names].apply(lambda column: pd.to_numeric(column, errors="coerce"))
    matrix = matrix.replace([np.inf, -np.inf], np.nan)
    if matrix.notna().sum().sum() == 0:
        raise HTTPException(status_code=422, detail="Uploaded traffic data has no usable values for this model")
    try:
        predictions = pipeline.predict(matrix)
        probabilities = pipeline.predict_proba(matrix)
        confidences = probabilities.max(axis=1)
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=422, detail=f"Unable to scan this dataset: {exc}") from exc

    counts = Counter(map(str, predictions))
    malicious = sum(1 for prediction in predictions if not is_benign(prediction))
    benign = len(predictions) - malicious
    result_preview = []
    preview_count = min(50, len(df))
    for index in range(preview_count):
        row = {
            "row": index + 1,
            "prediction": str(predictions[index]),
            "confidence": round(float(confidences[index]), 4),
            "classification": "Benign" if is_benign(predictions[index]) else "Malicious",
        }
        result_preview.append(row)
    duration_ms = max(0, int((time.perf_counter() - started) * 1000))
    dataset = create_dataset_record(db, owner_id, filename, content, df)
    run = DetectionRun(
        owner_id=owner_id,
        dataset_id=dataset.id,
        model_id=model.id,
        status="Completed",
        total_flows=int(len(predictions)),
        malicious_flows=int(malicious),
        benign_flows=int(benign),
        attack_distribution_json=dict(counts),
        average_confidence=float(np.mean(confidences)),
        duration_ms=duration_ms,
        result_preview_json=result_preview,
    )
    db.add(run)
    db.flush()
    return run, dataset
