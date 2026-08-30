from typing import Any
import requests

from src.config import API_BASE_URL, API_TIMEOUT_SECONDS


class ApiError(Exception):
    """A user-safe error returned from the investigation API."""


class ApiClient:
    def __init__(self, base_url: str = API_BASE_URL) -> None:
        self.base_url = base_url

    def _request(self, method: str, path: str, **kwargs: Any) -> dict[str, Any]:
        try:
            response = requests.request(method, f"{self.base_url}{path}", timeout=API_TIMEOUT_SECONDS, **kwargs)
            if not response.ok:
                try:
                    detail = response.json().get("detail", response.text)
                except ValueError:
                    detail = response.text
                raise ApiError(f"API error {response.status_code}: {detail}")
            return response.json()
        except requests.RequestException as exc:
            raise ApiError(f"Unable to reach the backend at {self.base_url}. {exc}") from exc

    def health(self) -> dict[str, Any]:
        return self._request("GET", "/health")

    def upload_file(self, filename: str, content: bytes, content_type: str | None = None) -> dict[str, Any]:
        return self._request("POST", "/ingestion/file", files={"file": (filename, content, content_type or "application/octet-stream")})

    def ingest_text(self, logs: str) -> dict[str, Any]:
        return self._request("POST", "/ingestion/text", json={"logs": logs})

    def events(self, ingestion_id: str) -> dict[str, Any]:
        return self._request("GET", f"/incidents/{ingestion_id}/events")

    def incidents(self, ingestion_id: str) -> dict[str, Any]:
        return self._request("GET", f"/incidents/{ingestion_id}")

    def summary(self, ingestion_id: str) -> dict[str, Any]:
        return self._request("GET", f"/incidents/{ingestion_id}/summary")


api = ApiClient()
