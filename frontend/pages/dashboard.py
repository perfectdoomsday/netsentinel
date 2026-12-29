import pandas as pd
import streamlit as st

from frontend.components.layout import empty_state, page_header, show_api_error
from frontend.services.api import APIError, get


def render(token: str):
    page_header("Overview", "Network activity, detection performance and recent execution history.")
    try:
        data = get("/api/v1/dashboard/summary", token)
    except APIError as error:
        show_api_error(error)
        return

    columns = st.columns(4)
    columns[0].metric("Traffic flows scanned", f"{data['total_flows']:,}")
    columns[1].metric("Malicious flows", f"{data['malicious_flows']:,}")
    columns[2].metric("Benign flows", f"{data['benign_flows']:,}")
    rate = data["malicious_flows"] / data["total_flows"] * 100 if data["total_flows"] else 0
    columns[3].metric("Malicious rate", f"{rate:.2f}%")

    columns = st.columns(3)
    columns[0].metric("Detection runs", data["total_scans"])
    columns[1].metric("Datasets", data["datasets"])
    columns[2].metric("ML models", data["models"])

    left, right = st.columns([1.2, 1])
    with left:
        st.subheader("Predicted traffic classes · latest 8 scans")
        distribution = data.get("attack_distribution", {})
        if distribution:
            chart_df = pd.DataFrame(
                [{"Class": name, "Flows": count} for name, count in distribution.items()]
            ).set_index("Class").sort_values("Flows", ascending=False)
            st.bar_chart(chart_df, height=300)
            st.caption("Class counts are aggregated from the eight most recent detection runs.")
        else:
            empty_state(
                "No detections yet",
                "Train a model and scan a labelled or unlabelled network-flow CSV to populate the dashboard.",
            )

    with right:
        st.subheader("System status")
        st.success("Frontend connected to the API")
        st.caption("Database-backed metrics are loaded from your account's saved execution history.")
        st.markdown(
            f"**Stored datasets:** {data['datasets']}  \n**Registered models:** {data['models']}"
        )

    st.subheader("Recent activity")
    recent = data.get("recent_runs", [])
    if recent:
        table = pd.DataFrame(
            [
                {
                    "Run": item["id"],
                    "Executed": item["created_at"],
                    "Flows": item["total_flows"],
                    "Malicious": item["malicious_flows"],
                    "Benign": item["benign_flows"],
                    "Avg. confidence": f"{item['average_confidence']:.1%}",
                    "Duration": f"{item['duration_ms']} ms",
                    "Status": item["status"],
                }
                for item in recent
            ]
        )
        st.dataframe(table, use_container_width=True, hide_index=True)
    else:
        empty_state("Nothing to show", "Your detection runs will appear here after the first scan.")
