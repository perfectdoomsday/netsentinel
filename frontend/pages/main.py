import pandas as pd
import streamlit as st

from frontend.components.layout import page_header, show_api_error
from frontend.services.api import APIError, get, post


def render(token: str):
    page_header("Intrusion Detection", "Train a model from labelled flow data, then scan new network traffic records.")
    train_tab, scan_tab = st.tabs(["Train model", "Scan traffic"])

    with train_tab:
        st.markdown("#### Model training")
        st.caption("Upload a labelled CSV or Excel dataset. Numeric columns are used as features; the selected label column is excluded.")
        with st.form("train_form", clear_on_submit=False):
            training_file = st.file_uploader("Training dataset", type=["csv", "xlsx", "xls"], key="training_file")
            target = st.text_input("Label column", value="Label", help="For example, Label, class, attack, or outcome.")
            model_name = st.text_input("Model name (optional)", placeholder="Network Flow RF v1")
            train_submit = st.form_submit_button("Train classifier", type="primary", use_container_width=True)
        if train_submit:
            if training_file is None:
                st.warning("Choose a training file first.")
            elif not target.strip():
                st.warning("Enter the label column name.")
            else:
                with st.spinner("Validating data and training Random Forest model…"):
                    try:
                        response = post(
                            "/api/v1/models/train",
                            token,
                            data={"label_column": target.strip(), "model_name": model_name.strip()},
                            files={"file": (training_file.name, training_file.getvalue(), training_file.type or "application/octet-stream")},
                        )
                    except APIError as error:
                        show_api_error(error)
                    else:
                        model = response["model"]
                        st.success(f"Model #{model['id']} trained and activated.")
                        metrics = model["metrics_json"]
                        cols = st.columns(4)
                        cols[0].metric("Accuracy", f"{model['accuracy']:.1%}")
                        cols[1].metric("Precision", f"{model['precision_score']:.1%}")
                        cols[2].metric("Recall", f"{model['recall']:.1%}")
                        cols[3].metric("F1 score", f"{model['f1_score']:.1%}")
                        st.caption(f"Fit on {response['training_rows']:,} rows and evaluated on {response['test_rows']:,} holdout rows.")
                        top_features = metrics.get("top_features", [])
                        if top_features:
                            st.markdown("**Most influential features**")
                            st.dataframe(pd.DataFrame(top_features), use_container_width=True, hide_index=True)

    with scan_tab:
        st.markdown("#### Scan network traffic")
        try:
            models = get("/api/v1/models?limit=100", token).get("items", [])
        except APIError as error:
            show_api_error(error)
            models = []
        if not models:
            st.info("No trained model is available yet. Train a model in the first tab.")
        else:
            active = next((model for model in models if model["is_active"]), models[0])
            choices = {f"#{item['id']} · {item['name']} · F1 {item['f1_score']:.2f}": item["id"] for item in models}
            selected_label = st.selectbox("Detection model", list(choices), index=list(choices).index(next((key for key, value in choices.items() if value == active["id"]), list(choices)[0])))
            scan_file = st.file_uploader("Traffic dataset", type=["csv", "xlsx", "xls", "json"], key="scan_file")
            if st.button("Run intrusion scan", type="primary", use_container_width=True):
                if scan_file is None:
                    st.warning("Choose a dataset to scan.")
                else:
                    with st.spinner("Scanning network flows…"):
                        try:
                            response = post(
                                f"/api/v1/detections/scan?model_id={choices[selected_label]}",
                                token,
                                files={"file": (scan_file.name, scan_file.getvalue(), scan_file.type or "application/octet-stream")},
                            )
                        except APIError as error:
                            show_api_error(error)
                        else:
                            run = response["run"]
                            st.success(f"Scan #{run['id']} completed and saved to history.")
                            cols = st.columns(4)
                            cols[0].metric("Total flows", f"{run['total_flows']:,}")
                            cols[1].metric("Malicious", f"{run['malicious_flows']:,}")
                            cols[2].metric("Benign", f"{run['benign_flows']:,}")
                            cols[3].metric("Mean confidence", f"{run['average_confidence']:.1%}")
                            dist = run["attack_distribution_json"]
                            if dist:
                                st.markdown("**Predicted class distribution**")
                                st.bar_chart(pd.DataFrame([{"Class": key, "Flows": value} for key, value in dist.items()]).set_index("Class"))
                            st.markdown("**First 50 flow predictions**")
                            st.dataframe(pd.DataFrame(run["result_preview_json"]), use_container_width=True, hide_index=True)
                            st.caption(f"Execution time: {run['duration_ms']} ms")
