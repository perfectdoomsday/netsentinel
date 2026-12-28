import pickle
import re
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

from backend.app.core.config import settings
from backend.app.models.records import Dataset, DetectionRun, ModelArtifact, PcapCapture
from backend.app.services.datasets import create_dataset_record


_FEATURE_ALIASES = {
    "tot_fwd_pkts": "total_fwd_packets",
    "tot_bwd_pkts": "total_backward_packets",
    "totlen_fwd_pkts": "total_length_of_fwd_packets",
    "totlen_bwd_pkts": "total_length_of_bwd_packets",
    "fwd_pkt_len_max": "fwd_packet_length_max",
    "fwd_pkt_len_min": "fwd_packet_length_min",
    "fwd_pkt_len_mean": "fwd_packet_length_mean",
    "fwd_pkt_len_std": "fwd_packet_length_std",
    "bwd_pkt_len_max": "bwd_packet_length_max",
    "bwd_pkt_len_min": "bwd_packet_length_min",
    "bwd_pkt_len_mean": "bwd_packet_length_mean",
    "bwd_pkt_len_std": "bwd_packet_length_std",
    "flow_byts_s": "flow_bytes_s",
    "flow_pkts_s": "flow_packets_s",
    "pkt_len_min": "min_packet_length",
    "pkt_len_max": "max_packet_length",
    "pkt_len_mean": "packet_length_mean",
    "pkt_len_std": "packet_length_std",
    "pkt_len_var": "packet_length_variance",
    "avg_pkt_size": "average_packet_size",
    "avg_fwd_seg_size": "average_fwd_segment_size",
    "avg_bwd_seg_size": "average_backward_segment_size",
    "subflow_fwd_pkts": "subflow_fwd_packets",
    "subflow_fwd_byts": "subflow_fwd_bytes",
    "subflow_bwd_pkts": "subflow_backward_packets",
    "subflow_bwd_byts": "subflow_backward_bytes",
    "init_fwd_win_byts": "init_win_bytes_forward",
    "init_bwd_win_byts": "init_win_bytes_backward",
    "dst_port": "destination_port",
    "src_port": "source_port",
    "dst_ip": "destination_ip",
    "src_ip": "source_ip",
    "fwd_seg_size_min": "min_seg_size_forward",
    "fwd_seg_size_avg": "average_fwd_segment_size",
    "bwd_seg_size_avg": "average_backward_segment_size",
    "pkt_size_avg": "average_packet_size",
    "fwd_header_len": "fwd_header_length",
    "bwd_header_len": "bwd_header_length",
    "fwd_iat_tot": "fwd_iat_total",
    "bwd_iat_tot": "bwd_iat_total",
    "fwd_act_data_pkts": "act_data_pkt_fwd",
    "bwd_seg_size_avg": "average_backward_segment_size",
    "fwd_byts_b_avg": "fwd_avg_bytes_bulk",
    "fwd_pkts_b_avg": "fwd_avg_packets_bulk",
    "bwd_byts_b_avg": "bwd_avg_bytes_bulk",
    "bwd_pkts_b_avg": "bwd_avg_packets_bulk",
    "fwd_blk_rate_avg": "fwd_avg_bulk_rate",
    "bwd_blk_rate_avg": "bwd_avg_bulk_rate",
    "fin_flag_cnt": "fin_flag_count",
    "syn_flag_cnt": "syn_flag_count",
    "rst_flag_cnt": "rst_flag_count",
    "psh_flag_cnt": "psh_flag_count",
    "ack_flag_cnt": "ack_flag_count",
    "urg_flag_cnt": "urg_flag_count",
    "ece_flag_cnt": "ece_flag_count",
}


def _feature_key(name: object) -> str:
    key = re.sub(r"[^a-z0-9]+", "_", str(name).strip().lower()).strip("_")
    return _FEATURE_ALIASES.get(key, key)


def _align_model_features(
    df: pd.DataFrame,
    feature_names: list[str],
    *,
    minimum_coverage: float = 0.0,
) -> pd.DataFrame:
    """Align CICFlowMeter names to the model's training feature order."""
    source_by_key: dict[str, str] = {}
    for column in df.columns:
        key = _feature_key(column)
        if key in source_by_key:
            raise HTTPException(status_code=422, detail=f"Ambiguous flow feature columns map to {key}")
        source_by_key[key] = str(column)

    aligned = pd.DataFrame(index=df.index)
    matched = 0
    for target in feature_names:
        source = source_by_key.get(_feature_key(target))
        if source is None:
            aligned[target] = np.nan
        else:
            aligned[target] = df[source]
            matched += 1

    coverage = matched / max(len(feature_names), 1)
    if coverage < minimum_coverage:
        raise HTTPException(
            status_code=422,
            detail=(
                f"PCAP flow features match only {coverage:.0%} of this model's training "
                f"features; at least {minimum_coverage:.0%} is required. Train with a "
                "compatible labelled CICFlowMeter flow dataset."
            ),
        )
    return aligned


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
    matrix = _align_model_features(
        df.drop(columns=[model.target_column], errors="ignore"), feature_names
    ).apply(lambda column: pd.to_numeric(column, errors="coerce"))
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



def scan_pcap_capture(
    db: Session,
    owner_id: int,
    model: ModelArtifact,
    capture: PcapCapture,
) -> tuple[DetectionRun, Dataset]:
    """Scan a PCAP-derived flow file in bounded chunks."""
    from pathlib import Path

    started = time.perf_counter()
    flow_path = Path(capture.flows_path).resolve()
    data_root = Path(settings.data_dir).expanduser().resolve()
    if not flow_path.is_file() or not flow_path.is_relative_to(data_root):
        raise HTTPException(status_code=404, detail="Processed flow file is unavailable")

    try:
        pipeline = pickle.loads(model.artifact_blob)
        columns = list(pd.read_csv(flow_path, nrows=0).columns)
    except Exception as exc:
        raise HTTPException(status_code=422, detail="Could not load model or processed flow CSV") from exc

    _align_model_features(pd.DataFrame(columns=columns), model.feature_columns_json, minimum_coverage=0.8)

    counts: Counter = Counter()
    total_rows = 0
    benign = 0
    confidence_sum = 0.0
    usable_values = 0
    null_cells = 0
    preview: list[dict] = []

    try:
        for chunk in pd.read_csv(flow_path, chunksize=settings.pcap_scan_chunk_rows, low_memory=False):
            matrix = _align_model_features(
                chunk.drop(columns=[model.target_column], errors="ignore"),
                model.feature_columns_json,
                minimum_coverage=0.8,
            ).apply(lambda column: pd.to_numeric(column, errors="coerce"))
            matrix = matrix.replace([np.inf, -np.inf], np.nan)
            usable_values += int(matrix.notna().sum().sum())
            null_cells += int(matrix.isna().sum().sum())
            predictions = pipeline.predict(matrix)
            probabilities = pipeline.predict_proba(matrix)
            confidences = probabilities.max(axis=1)

            counts.update(map(str, predictions))
            benign += sum(1 for prediction in predictions if is_benign(prediction))
            confidence_sum += float(np.sum(confidences))
            for offset, (prediction, confidence) in enumerate(zip(predictions, confidences, strict=False)):
                if len(preview) >= 50:
                    break
                preview.append(
                    {
                        "row": total_rows + offset + 1,
                        "prediction": str(prediction),
                        "confidence": round(float(confidence), 4),
                        "classification": "Benign" if is_benign(prediction) else "Malicious",
                    }
                )
            total_rows += len(chunk)
            if total_rows > settings.max_pcap_flows:
                raise HTTPException(status_code=413, detail="Processed flow count exceeds the configured limit")
    except HTTPException:
        raise
    except (OSError, ValueError, TypeError, pd.errors.ParserError) as exc:
        raise HTTPException(status_code=422, detail=f"Could not scan processed flow data: {exc}") from exc

    if total_rows == 0 or usable_values == 0:
        raise HTTPException(status_code=422, detail="Capture contains no usable numeric flow features")

    dataset = Dataset(
        owner_id=owner_id,
        filename=capture.filename[:255],
        file_format="pcap",
        file_size_bytes=capture.file_size_bytes,
        sha256=capture.sha256,
        row_count=total_rows,
        column_count=len(columns),
        columns_json=columns,
        null_cells=null_cells,
        duplicate_rows=0,
    )
    db.add(dataset)
    db.flush()
    run = DetectionRun(
        owner_id=owner_id,
        dataset_id=dataset.id,
        pcap_capture_id=capture.id,
        model_id=model.id,
        status="Completed",
        total_flows=total_rows,
        malicious_flows=total_rows - benign,
        benign_flows=benign,
        attack_distribution_json=dict(counts),
        average_confidence=confidence_sum / total_rows,
        duration_ms=max(0, int((time.perf_counter() - started) * 1000)),
        result_preview_json=preview,
    )
    db.add(run)
    db.flush()
    return run, dataset
