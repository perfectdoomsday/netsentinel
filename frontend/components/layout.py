import streamlit as st


def page_header(title: str, subtitle: str):
    st.markdown(f"<div class='page-title'>{title}</div>", unsafe_allow_html=True)
    st.markdown(f"<div class='page-subtitle'>{subtitle}</div>", unsafe_allow_html=True)


def show_api_error(error: Exception):
    st.error(str(error))


def empty_state(title: str, message: str):
    st.info(f"**{title}**\n\n{message}")
