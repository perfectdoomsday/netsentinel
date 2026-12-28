import pandas as pd
import streamlit as st

from frontend.components.layout import empty_state, page_header, show_api_error
from frontend.services.api import APIError, delete, get, post


def render(token: str, role: str):
    page_header("Data Management", "Inspect uploaded network-flow datasets and manage your saved dataset records.")
    if role in {"Admin", "User"}:
        with st.expander("Upload and inspect a dataset", expanded=True):
            file = st.file_uploader("Select CSV, Excel or JSON", type=["csv", "xlsx", "xls", "json"], key="dataset_inspect")
            if st.button("Validate and inspect", type="primary", disabled=file is None):
                with st.spinner("Validating file and generating a data profile…"):
                    try:
                        result = post(
                            "/api/v1/datasets/inspect",
                            token,
                            files={"file": (file.name, file.getvalue(), file.type or "application/octet-stream")},
                        )
                    except APIError as error:
                        show_api_error(error)
                    else:
                        dataset = result["dataset"]
                        st.success(f"Dataset #{dataset['id']} validated and saved.")
                        cols = st.columns(4)
                        cols[0].metric("Rows", f"{dataset['row_count']:,}")
                        cols[1].metric("Columns", dataset["column_count"])
                        cols[2].metric("Missing cells", f"{dataset['null_cells']:,}")
                        cols[3].metric("Duplicate rows", f"{dataset['duplicate_rows']:,}")
                        if result["warnings"]:
                            for warning in result["warnings"]:
                                st.warning(warning)
                        st.caption("Numeric columns: " + (", ".join(result["numeric_columns"]) or "None detected"))
                        st.dataframe(pd.DataFrame(result["preview"]), use_container_width=True, hide_index=True)

    st.subheader("Saved datasets")
    search = st.text_input("Search by filename or format", placeholder="Filter datasets…")
    try:
        data = get("/api/v1/datasets?limit=200", token)
    except APIError as error:
        show_api_error(error)
        return
    items = data.get("items", [])
    if search:
        query = search.lower()
        items = [item for item in items if query in item["filename"].lower() or query in item["file_format"].lower()]
    if not items:
        empty_state("No dataset records", "Upload a traffic dataset above to create a validated record.")
        return
    frame = pd.DataFrame(
        [
            {
                "ID": item["id"],
                "Filename": item["filename"],
                "Format": item["file_format"].upper(),
                "Rows": item["row_count"],
                "Columns": item["column_count"],
                "Size (KB)": round(item["file_size_bytes"] / 1024, 1),
                "Missing": item["null_cells"],
                "Duplicates": item["duplicate_rows"],
                "Created": item["created_at"],
            }
            for item in items
        ]
    )
    sort_by = st.selectbox("Sort by", ["Created", "Filename", "Rows", "Size (KB)"])
    frame = frame.sort_values(sort_by, ascending=sort_by == "Filename", kind="stable")
    st.dataframe(frame, use_container_width=True, hide_index=True)
    if role in {"Admin", "User"}:
        delete_id = st.number_input("Dataset ID to delete", min_value=1, step=1, key="delete_dataset_id")
        if st.button("Delete dataset record", type="secondary"):
            try:
                delete(f"/api/v1/datasets/{int(delete_id)}", token)
            except APIError as error:
                show_api_error(error)
            else:
                st.success(f"Dataset record #{int(delete_id)} deleted.")
                st.rerun()
    st.caption("Tabular uploads are processed in memory. PCAP captures and extracted flow CSVs are retained under DATA_DIR until the owner or an Admin deletes them.")
