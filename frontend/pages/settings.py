import streamlit as st

from frontend.components.layout import page_header, show_api_error
from frontend.services.api import APIError, get, patch


def render(token: str):
    page_header("Settings", "Update your account profile and review the active security configuration.")
    try:
        user = get("/api/v1/auth/me", token)
    except APIError as error:
        show_api_error(error)
        return
    st.markdown("#### Profile")
    with st.form("profile_form"):
        st.text_input("Email", value=user["email"], disabled=True)
        name = st.text_input("Full name", value=user["full_name"])
        st.text_input("Role", value=user["role"], disabled=True)
        submitted = st.form_submit_button("Save profile", type="primary")
    if submitted:
        try:
            updated = patch("/api/v1/auth/me", token, json={"full_name": name})
        except APIError as error:
            show_api_error(error)
        else:
            st.success("Profile updated.")
            st.session_state["user"] = updated
    st.divider()
    st.markdown("#### Security and application configuration")
    st.write({
        "Authentication": "JWT bearer token",
        "Password hashing": "Argon2id",
        "Authorization": "Backend-enforced roles (Admin, User, Viewer)",
        "Database": "PostgreSQL in production; SQLite supported locally",
        "Upload limit": "20 MB by default (configurable by API environment variable)",
    })
    st.caption("Access tokens expire automatically. Sign out on shared devices. Password reset and external identity-provider integration are not included in this release.")
