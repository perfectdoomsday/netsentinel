import numpy as np
import pandas as pd


def traffic_frame(rows: int, include_label: bool = True) -> pd.DataFrame:
    rng = np.random.default_rng(23)
    labels = np.array(["BENIGN"] * (rows // 2) + ["Bot"] * (rows - rows // 2))
    rng.shuffle(labels)
    malicious = labels == "Bot"
    data = {
        "Flow Duration": rng.normal(1200 + malicious * 4800, 120, rows).clip(1),
        "Total Fwd Packets": rng.normal(8 + malicious * 75, 3, rows).clip(0),
        "Flow Bytes/s": rng.normal(300 + malicious * 3200, 80, rows).clip(0),
    }
    if include_label:
        data["Label"] = labels
    return pd.DataFrame(data)


def csv_upload(frame: pd.DataFrame):
    return {"file": ("flows.csv", frame.to_csv(index=False).encode(), "text/csv")}


def test_authenticated_data_train_scan_and_export_flow(client, register_user):
    token = register_user()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    inspect = client.post(
        "/api/v1/datasets/inspect",
        headers=headers,
        files=csv_upload(traffic_frame(40)),
    )
    assert inspect.status_code == 201, inspect.text
    assert inspect.json()["dataset"]["row_count"] == 40
    assert "Flow Duration" in inspect.json()["numeric_columns"]

    training = client.post(
        "/api/v1/models/train",
        headers=headers,
        data={"label_column": "Label", "model_name": "API workflow model"},
        files=csv_upload(traffic_frame(100)),
    )
    assert training.status_code == 201, training.text
    model_id = training.json()["model"]["id"]
    assert training.json()["model"]["algorithm"] == "RandomForestClassifier"

    scan = client.post(
        f"/api/v1/detections/scan?model_id={model_id}",
        headers=headers,
        files=csv_upload(traffic_frame(25, include_label=False)),
    )
    assert scan.status_code == 201, scan.text
    run = scan.json()["run"]
    assert run["total_flows"] == 25
    assert run["malicious_flows"] + run["benign_flows"] == 25

    history = client.get("/api/v1/detections", headers=headers)
    assert history.status_code == 200
    assert history.json()["total"] == 1

    exported = client.get("/api/v1/detections/export/csv", headers=headers)
    assert exported.status_code == 200
    assert "run_id" in exported.text
