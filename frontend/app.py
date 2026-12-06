import streamlit as st

from frontend.pages import admin, dashboard, data_management, history, main, settings
from frontend.services.api import APIError, get, post

st.set_page_config(page_title="NetSentinel | Network Intrusion Detection", page_icon="🛡️", layout="wide", initial_sidebar_state="expanded")

with open("frontend/assets/style.css", encoding="utf-8") as stylesheet:
    st.markdown(stylesheet.read(), unsafe_allow_html=True)

if "token" not in st.session_state:
    st.session_state.token = None
if "user" not in st.session_state:
    st.session_state.user = None


def authentication_screen():
    st.markdown("# NetSentinel")
    st.markdown("### Network Intrusion Detection & Traffic Analytics")
    st.write("Securely inspect network-flow datasets, train your own traffic classifier, and identify suspicious flows.")
    login_tab, register_tab = st.tabs(["Sign in", "Create account"])
    with login_tab:
        with st.form("login_form"):
            email = st.text_input("Email address")
            password = st.text_input("Password", type="password")
            submitted = st.form_submit_button("Sign in", type="primary", use_container_width=True)
        if submitted:
            try:
                result = post("/api/v1/auth/login", "", json={"email": email, "password": password})
            except APIError as error:
                st.error(str(error))
            else:
                st.session_state.token = result["access_token"]
                st.session_state.user = result["user"]
                st.rerun()
    with register_tab:
        with st.form("register_form"):
            name = st.text_input("Full name", key="register_name")
            email = st.text_input("Email address", key="register_email")
            password = st.text_input("Password (minimum 12 characters)", type="password", key="register_password")
            confirm = st.text_input("Confirm password", type="password")
            submitted = st.form_submit_button("Create account", type="primary", use_container_width=True)
        if submitted:
            if password != confirm:
                st.error("The passwords do not match.")
            else:
                try:
                    post("/api/v1/auth/register", "", json={"email": email, "full_name": name, "password": password})
                except APIError as error:
                    st.error(str(error))
                else:
                    st.success("Account created. Sign in to continue.")


if not st.session_state.token:
    authentication_screen()
    st.stop()

try:
    current_user = get("/api/v1/auth/me", st.session_state.token)
    st.session_state.user = current_user
except APIError:
    st.session_state.token = None
    st.session_state.user = None
    st.warning("Your session is no longer valid. Please sign in again.")
    st.rerun()

user = st.session_state.user
with st.sidebar:
    st.markdown("## NetSentinel")
    st.caption("NETWORK DEFENCE CONSOLE")
    st.divider()
    st.markdown(f"**{user['full_name']}**")
    st.caption(f"{user['email']} · {user['role']}")
    options = ["Overview", "Intrusion Detection", "Data Management", "History & Reports", "Settings"]
    if user["role"] == "Admin":
        options.append("Administration")
    selected = st.radio("Workspace", options, label_visibility="collapsed")
    st.divider()
    if st.button("Sign out", use_container_width=True):
        st.session_state.token = None
        st.session_state.user = None
        st.rerun()
    st.caption("NetSentinel 1.0 · API-backed workspace")

token = st.session_state.token
if selected == "Overview":
    dashboard.render(token)
elif selected == "Intrusion Detection":
    if user["role"] == "Viewer":
        st.info("Viewer accounts have read-only access. Ask an administrator for User access to train models or scan traffic.")
    else:
        main.render(token)
elif selected == "Data Management":
    data_management.render(token, user["role"])
elif selected == "History & Reports":
    history.render(token)
elif selected == "Settings":
    settings.render(token)
elif selected == "Administration" and user["role"] == "Admin":
    admin.render(token)
