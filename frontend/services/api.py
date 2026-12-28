import os
from typing import Any

import requests
from dotenv import load_dotenv

load_dotenv()

API_BASE_URL = os.getenv("API_BASE_URL", "http://localhost:8000").rstrip("/")
if not API_BASE_URL.startswith(("http://", "https://")):
    API_BASE_URL = f"https://{API_BASE_URL}"
API_TIMEOUT = int(os.getenv("API_TIMEOUT_SECONDS", "90"))


class APIError(RuntimeError):
    """Readable error returned by the NetSentinel API client."""

    def __init__(self, message: str, status_code: int | None = None):
        super().__init__(message)
        self.status_code = status_code


def request(
    method: str,
    path: str,
    token: str | None = None,
    *,
    json: dict | None = None,
    data: dict | None = None,
    files: dict | None = None,
    timeout: int | None = None,
) -> Any:
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        response = requests.request(
            method,
            f"{API_BASE_URL}{path}",
            headers=headers,
            json=json,
            data=data,
            files=files,
            timeout=timeout or API_TIMEOUT,
        )
    except requests.RequestException as exc:
        raise APIError(
            f"Could not reach the API at {API_BASE_URL}. Check that the backend is running and API_BASE_URL is correct."
        ) from exc
    if not response.ok:
        try:
            payload = response.json()
            detail = payload.get("detail", payload)
            if isinstance(detail, list):
                detail = "; ".join(item.get("msg", str(item)) for item in detail)
        except ValueError:
            detail = response.text[:500] or response.reason
        raise APIError(str(detail), response.status_code)
    if response.status_code == 204:
        return None
    content_type = response.headers.get("content-type", "")
    if "application/json" in content_type:
        return response.json()
    return response.content


def get(path: str, token: str):
    return request("GET", path, token)


def post(path: str, token: str, *, json: dict | None = None, data: dict | None = None, files: dict | None = None, timeout: int | None = None):
    return request("POST", path, token, json=json, data=data, files=files, timeout=timeout)


def download(path: str, token: str, timeout: int = 1800) -> bytes:
    """Download a binary or CSV response from the API."""
    return request("GET", path, token, timeout=timeout)


def patch(path: str, token: str, *, json: dict):
    return request("PATCH", path, token, json=json)


def delete(path: str, token: str):
    return request("DELETE", path, token)
