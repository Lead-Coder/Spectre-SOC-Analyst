from typing import Any
import requests
import streamlit as st

from src.config import API_BASE_URL, API_TIMEOUT_SECONDS


class ApiError(Exception):
    """A user-safe error returned from the investigation API."""


class ApiClient:
    def __init__(self, base_url: str = API_BASE_URL) -> None:
        self.base_url = base_url

    def _request(self, method: str, path: str, **kwargs: Any) -> Any:
        try:
            response = requests.request(method, f"{self.base_url}{path}", timeout=API_TIMEOUT_SECONDS,
                                        auth=st.session_state.get('api_credentials'), **kwargs)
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

    def session(self):
        return self._request('GET', '/health/session')

    def ingestions(self):
        return self._request("GET", "/ingestion")

    def evidence(self, incident_id):
        return self._request("GET", f"/investigation/{incident_id}/evidence")

    def runs(self, incident_id):
        return self._request("GET", f"/investigation/{incident_id}/runs")

    def run(self, run_id):
        return self._request("GET", f"/investigation/runs/{run_id}")

    def start_run(self, incident_id):
        return self._request("POST", f"/investigation/{incident_id}")

    def search(self, query, knowledge_type):
        return self._request("POST", "/threat-intelligence/search",
                             json={"query": query, "knowledge_type": knowledge_type})

    def audit(self, incident_id):
        return self._request("GET", "/audit", params={"incident_id": incident_id or None})

    def evaluations(self):
        return self._request("GET", "/evaluation")

    def evaluate(self):
        return self._request("POST", "/evaluation")

    def dependencies(self):
        return self._request("GET", "/health/dependencies")

    def ask(self, incident_id, question):
        return self._request("POST", f"/investigation/{incident_id}/question", json={"question": question})

    def similar(self, incident_id):
        return self._request("GET", f"/investigation/{incident_id}/similar")

    def review(self, incident_id):
        return self._request("GET", f"/investigation/{incident_id}/review")

    def update_review(self, incident_id, status, note):
        return self._request("POST", f"/investigation/{incident_id}/review",
                             json={"status": status, "note": note})


api = ApiClient()
