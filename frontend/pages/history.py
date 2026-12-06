import pandas as pd
import streamlit as st

from frontend.components.layout import empty_state, page_header, show_api_error
from frontend.services.api import APIError, get, request


def render(token: str):
    page_header("History & Reports", "Review previous scans, inspect predictions and export execution records.")
    try:
        data = get("/api/v1/detections?limit=200", token)
    except APIError as error:
        show_api_error(error)
        return
    runs = data.get("items", [])
    if not runs:
        empty_state("No detection history", "Completed scans are recorded here with flow counts, confidence and duration.")
        return
    table = pd.DataFrame(
        [
            {
                "Run ID": run["id"],
                "Date": run["created_at"],
                "Total flows": run["total_flows"],
                "Malicious": run["malicious_flows"],
                "Benign": run["benign_flows"],
                "Mean confidence": round(run["average_confidence"], 4),
                "Duration (ms)": run["duration_ms"],
                "Status": run["status"],
            }
            for run in runs
        ]
    )
    st.dataframe(table, use_container_width=True, hide_index=True)
    run_ids = [run["id"] for run in runs]
    selected = st.selectbox("View a run", run_ids)
    selected_run = next(run for run in runs if run["id"] == selected)
    if len(runs) >= 2:
        st.markdown("#### Compare two previous runs")
        compare_ids = [run["id"] for run in runs if run["id"] != selected]
        compare_id = st.selectbox("Baseline run", compare_ids, key="compare_run_id")
        baseline = next(run for run in runs if run["id"] == compare_id)
        compare_rows = []
        for metric, key, is_percent in [
            ("Total flows", "total_flows", False),
            ("Malicious flows", "malicious_flows", False),
            ("Benign flows", "benign_flows", False),
            ("Mean confidence", "average_confidence", True),
            ("Duration (ms)", "duration_ms", False),
        ]:
            old_value = baseline[key]
            new_value = selected_run[key]
            compare_rows.append({"Metric": metric, f"Run #{compare_id}": f"{old_value:.1%}" if is_percent else old_value, f"Run #{selected}": f"{new_value:.1%}" if is_percent else new_value})
        st.dataframe(pd.DataFrame(compare_rows), use_container_width=True, hide_index=True)
    left, right = st.columns(2)
    with left:
        st.markdown("**Predicted label distribution**")
        st.bar_chart(pd.DataFrame([{"Label": key, "Flows": value} for key, value in selected_run["attack_distribution_json"].items()]).set_index("Label"))
    with right:
        st.markdown("**Run details**")
        st.write({
            "Model ID": selected_run["model_id"],
            "Dataset ID": selected_run["dataset_id"],
            "Total flows": selected_run["total_flows"],
            "Average confidence": f"{selected_run['average_confidence']:.2%}",
            "Duration": f"{selected_run['duration_ms']} ms",
        })
    st.markdown("**Prediction preview (up to 50 flows)**")
    st.dataframe(pd.DataFrame(selected_run["result_preview_json"]), use_container_width=True, hide_index=True)
    try:
        csv_data = request("GET", "/api/v1/detections/export/csv", token)
        st.download_button("Download full history (CSV)", csv_data, file_name="netsentinel-history.csv", mime="text/csv")
    except APIError as error:
        show_api_error(error)
