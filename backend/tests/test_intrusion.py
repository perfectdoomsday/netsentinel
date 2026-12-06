import numpy as np
import pandas as pd
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from backend.app.core.database import Base
from backend.app.models.user import User
from backend.app.core.security import hash_password
from backend.app.services.intrusion import scan_dataframe, train_classifier


def synthetic_flows(rows=100):
    rng = np.random.default_rng(7)
    labels = np.array(["BENIGN"] * (rows // 2) + ["DDoS"] * (rows - rows // 2))
    rng.shuffle(labels)
    malicious = labels == "DDoS"
    return pd.DataFrame(
        {
            "Flow Duration": rng.normal(1000 + malicious * 5000, 150, rows).clip(1),
            "Total Fwd Packets": rng.normal(10 + malicious * 90, 4, rows).clip(0),
            "Flow Bytes/s": rng.normal(200 + malicious * 4000, 100, rows).clip(0),
            "Label": labels,
        }
    )


def test_train_and_scan_pipeline_persists_summary():
    engine = create_engine("sqlite://")
    TestingSessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    Base.metadata.create_all(engine)
    db = TestingSessionLocal()
    user = User(
        email="ml@example.com",
        full_name="ML User",
        hashed_password=hash_password("StrongPassword!123"),
        role="User",
    )
    db.add(user)
    db.flush()
    training = synthetic_flows(120)
    csv_bytes = training.to_csv(index=False).encode()
    model, dataset, training_rows, test_rows, _ = train_classifier(
        db, user.id, "train.csv", csv_bytes, training, "Label", "test-random-forest"
    )
    assert training_rows > 0 and test_rows > 0
    assert 0 <= model.f1_score <= 1
    assert dataset.row_count == 120

    scan = synthetic_flows(30).drop(columns=["Label"])
    run, scan_dataset = scan_dataframe(db, user.id, model, "traffic.csv", scan.to_csv(index=False).encode(), scan)
    assert run.total_flows == 30
    assert run.malicious_flows + run.benign_flows == 30
    assert scan_dataset.row_count == 30
    assert len(run.result_preview_json) == 30
    db.commit()
    db.close()
    Base.metadata.drop_all(engine)
    engine.dispose()
