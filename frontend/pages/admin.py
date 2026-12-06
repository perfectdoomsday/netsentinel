import pandas as pd
import streamlit as st

from frontend.components.layout import empty_state, page_header, show_api_error
from frontend.services.api import APIError, get, patch


def render(token: str):
    page_header("Administration", "Manage user roles and inspect the application audit trail.")
    users_tab, audit_tab = st.tabs(["Users & roles", "Audit logs"])
    with users_tab:
        try:
            data = get("/api/v1/admin/users?limit=200", token)
        except APIError as error:
            show_api_error(error)
        else:
            users = data.get("items", [])
            if users:
                frame = pd.DataFrame(
                    [{"ID": u["id"], "Name": u["full_name"], "Email": u["email"], "Role": u["role"], "Active": u["is_active"], "Created": u["created_at"]} for u in users]
                )
                st.dataframe(frame, use_container_width=True, hide_index=True)
                st.markdown("**Update access**")
                target_id = st.selectbox("User account", [u["id"] for u in users])
                target = next(u for u in users if u["id"] == target_id)
                role = st.selectbox("Role", ["Admin", "User", "Viewer"], index=["Admin", "User", "Viewer"].index(target["role"]))
                active = st.checkbox("Account active", value=target["is_active"])
                if st.button("Save access changes", type="primary"):
                    try:
                        patch(f"/api/v1/admin/users/{target_id}", token, json={"role": role, "is_active": active})
                    except APIError as error:
                        show_api_error(error)
                    else:
                        st.success("User access updated.")
                        st.rerun()
            else:
                empty_state("No users", "User accounts will be listed here.")
    with audit_tab:
        try:
            logs = get("/api/v1/admin/audit-logs?limit=200", token).get("items", [])
        except APIError as error:
            show_api_error(error)
        else:
            if logs:
                st.dataframe(pd.DataFrame(logs), use_container_width=True, hide_index=True)
            else:
                empty_state("No audit activity", "Sensitive user and model operations are recorded here.")
