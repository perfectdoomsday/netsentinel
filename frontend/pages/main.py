import pandas as pd
import streamlit as st
from pathlib import Path

from frontend.components.layout import page_header, show_api_error
from frontend.services.api import APIError, download, get, post


def _render_scan_result(response: dict) -> None:
    run = response["run"]
    st.success(f"Scan #{run['id']} completed and saved to history.")
    cols = st.columns(4)
    cols[0].metric("Total flows", f"{run['total_flows']:,}")
    cols[1].metric("Malicious", f"{run['malicious_flows']:,}")
    cols[2].metric("Benign", f"{run['benign_flows']:,}")
    cols[3].metric("Mean confidence", f"{run['average_confidence']:.1%}")
    distribution = run["attack_distribution_json"]
    if distribution:
        st.markdown("**Predicted class distribution**")
        st.bar_chart(
            pd.DataFrame([{"Class": key, "Flows": value} for key, value in distribution.items()])
            .set_index("Class")
        )
    st.markdown("**First 50 flow predictions**")
    st.dataframe(pd.DataFrame(run["result_preview_json"]), use_container_width=True, hide_index=True)
    st.caption(f"Execution time: {run['duration_ms']} ms")


def _model_selector(models: list[dict], key: str) -> tuple[str, int]:
    active = next((model for model in models if model["is_active"]), models[0])
    choices = {
        f"#{item['id']} · {item['name']} · F1 {item['f1_score']:.2f}": item["id"]
        for item in models
    }
    selected = st.selectbox(
        "Detection model",
        list(choices),
        index=list(choices).index(
            next((label for label, value in choices.items() if value == active["id"]), list(choices)[0])
        ),
        key=key,
    )
    return selected, choices[selected]


def render(token: str):
    page_header(
        "Intrusion Detection",
        "Train from labelled flow data, scan flow datasets, or process PCAP captures locally.",
    )
    train_tab, scan_tab, pcap_tab = st.tabs(["Train model", "Scan flow data", "PCAP captures"])

    with train_tab:
        st.markdown("#### Model training")
        st.caption(
            "Upload a labelled CSV or Excel flow dataset. PCAP captures do not contain "
            "ground-truth attack labels by themselves; use a labelled flow CSV for supervised training."
        )
        with st.form("train_form", clear_on_submit=False):
            training_file = st.file_uploader(
                "Training dataset", type=["csv", "xlsx", "xls"], key="training_file"
            )
            target = st.text_input("Label column", value="Label")
            model_name = st.text_input("Model name (optional)", placeholder="Network Flow RF v1")
            train_submit = st.form_submit_button(
                "Train classifier", type="primary", use_container_width=True
            )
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
                            files={
                                "file": (
                                    training_file.name,
                                    training_file.getvalue(),
                                    training_file.type or "application/octet-stream",
                                )
                            },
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
                        st.caption(
                            f"Fit on {response['training_rows']:,} rows and evaluated on "
                            f"{response['test_rows']:,} holdout rows."
                        )
                        top_features = metrics.get("top_features", [])
                        if top_features:
                            st.markdown("**Most influential features**")
                            st.dataframe(pd.DataFrame(top_features), use_container_width=True, hide_index=True)

    with scan_tab:
        st.markdown("#### Scan network-flow data")
        try:
            models = get("/api/v1/models?limit=100", token).get("items", [])
        except APIError as error:
            show_api_error(error)
            models = []
        if not models:
            st.info("No trained model is available yet. Train a model in the first tab.")
        else:
            selected_label, selected_model = _model_selector(models, "flow_model")
            scan_file = st.file_uploader(
                "Traffic dataset", type=["csv", "xlsx", "xls", "json"], key="scan_file"
            )
            if st.button("Run intrusion scan", type="primary", use_container_width=True):
                if scan_file is None:
                    st.warning("Choose a dataset to scan.")
                else:
                    with st.spinner("Scanning network flows…"):
                        try:
                            response = post(
                                f"/api/v1/detections/scan?model_id={selected_model}",
                                token,
                                files={
                                    "file": (
                                        scan_file.name,
                                        scan_file.getvalue(),
                                        scan_file.type or "application/octet-stream",
                                    )
                                },
                            )
                        except APIError as error:
                            show_api_error(error)
                        else:
                            _render_scan_result(response)

    with pcap_tab:
        st.markdown("#### Process a network capture")
        st.info(
            "Raw captures are retained on the API server under DATA_DIR. Processing runs "
            "synchronously; a large capture may take several minutes."
        )
        capture_file = st.file_uploader(
            "Upload PCAP / PCAPNG / CIC-IDS capture",
            type=["pcap", "pcapng", "pcap_iscx"],
            key="pcap_upload",
        )
        if st.button(
            "Extract network flows",
            type="primary",
            use_container_width=True,
            disabled=capture_file is None,
        ):
            with st.spinner("Saving capture and extracting flows with CICFlowMeter…"):
                try:
                    result = post(
                        "/api/v1/pcap/process",
                        token,
                        files={
                            "file": (
                                capture_file.name,
                                capture_file.getvalue(),
                                capture_file.type or "application/octet-stream",
                            )
                        },
                        timeout=1800,
                    )
                except APIError as error:
                    show_api_error(error)
                else:
                    st.success(
                        f"Capture #{result['id']} processed: {result['flow_count']:,} flows extracted."
                    )
                    st.json(
                        {
                            "filename": result["filename"],
                            "size_mb": round(result["file_size_bytes"] / (1024 * 1024), 2),
                            "flow_count": result["flow_count"],
                            "columns": result["columns_json"],
                            "sha256": result["sha256"],
                        }
                    )

        try:
            captures = get("/api/v1/pcap", token).get("items", [])
        except APIError as error:
            show_api_error(error)
            captures = []

        if captures:
            st.markdown("#### Stored captures")
            capture_choices = {
                f"#{item['id']} · {item['filename']} · {item['flow_count']:,} flows": item
                for item in captures
            }
            selected_label = st.selectbox("Capture to scan or export", list(capture_choices))
            capture = capture_choices[selected_label]
            cols = st.columns(3)
            cols[0].metric("Flows", f"{capture['flow_count']:,}")
            cols[1].metric("Capture size", f"{capture['file_size_bytes'] / (1024 * 1024):.1f} MB")
            cols[2].metric("Status", capture["status"])
            try:
                flow_csv = download(f"/api/v1/pcap/{capture['id']}/flows", token, timeout=1800)
                safe_stem = Path(capture["filename"]).stem.replace(" ", "_")
                st.download_button(
                    "Download extracted flow CSV",
                    data=flow_csv,
                    file_name=f"{safe_stem}.flows.csv",
                    mime="text/csv",
                    use_container_width=True,
                )
            except APIError as error:
                show_api_error(error)

            try:
                models = get("/api/v1/models?limit=100", token).get("items", [])
            except APIError as error:
                show_api_error(error)
                models = []
            if models:
                _, model_id = _model_selector(models, "pcap_model")
                if st.button("Scan this PCAP capture", type="primary", use_container_width=True):
                    with st.spinner("Scanning extracted flows in bounded chunks…"):
                        try:
                            response = post(
                                f"/api/v1/pcap/{capture['id']}/scan?model_id={model_id}",
                                token,
                                timeout=1800,
                            )
                        except APIError as error:
                            show_api_error(error)
                        else:
                            _render_scan_result(response)
            else:
                st.info("Train a model from a labelled flow CSV before scanning PCAP captures.")

            if st.button("Delete selected capture and its local files", type="secondary"):
                try:
                    from frontend.services.api import delete
                    delete(f"/api/v1/pcap/{capture['id']}", token)
                except APIError as error:
                    show_api_error(error)
                else:
                    st.success("Capture and extracted flow file deleted.")
                    st.rerun()
        else:
            st.caption("No PCAP captures have been processed yet.")
