import unittest
from unittest.mock import patch

from streamlit.testing.v1 import AppTest

from src.services.api_client import api, ApiError
from src.services.report_export import build_pdf


class WorkspaceTests(unittest.TestCase):
    def test_dashboard_empty_and_navigation(self):
        with patch.object(api, "session", return_value={"role": "admin"}), patch.object(
            api, "ingestions", return_value=[]
        ), patch.object(api, "health", return_value={"status": "healthy"}):
            view = AppTest.from_file("app.py").run()
            self.assertFalse(view.exception)
            view.radio(key="page_nav").set_value("Log Ingestion").run()
            self.assertFalse(view.exception)
            self.assertTrue(any("synthetic" in button.label for button in view.button))

    def test_login_screen(self):
        with patch.object(api, "session", side_effect=ApiError("API error 401: Authentication required.")):
            view = AppTest.from_file("app.py").run()
            self.assertFalse(view.exception)
            self.assertEqual(view.title[0].value, "SOC sign in")

    def test_investigation_shows_failed_run_with_observed_evidence(self):
        incident = {"incident_id": "case-1", "summary": "Authentication sequence",
                    "severity": "high", "event_count": 1, "detection": {"risk_score": 65}}
        event = {"event_id": "event-1", "timestamp": "2026-03-01T00:00:00Z",
                 "event_type": "authentication", "severity": "low", "message": "Synthetic evidence"}
        graph = {"nodes": [{"id": "event-1", "type": "event", "label": "Login"}], "edges": []}
        with (patch.object(api, "session", return_value={"role": "analyst"}),
              patch.object(api, "ingestions", return_value=[]),
              patch.object(api, "summary", return_value={}),
              patch.object(api, "events", return_value={"events": []}),
              patch.object(api, "incidents", return_value={"incidents": [incident]}),
              patch.object(api, "evidence", return_value={"events": [event], "timeline": [event],
                                                         "attack_graph": graph}),
              patch.object(api, "runs", return_value=[{"run_id": "run-1", "created_at": "2026-03-01",
                                                       "status": "failed"}]),
              patch.object(api, "run", return_value={"status": "failed", "errors": ["Provider unavailable"]}),
              patch.object(api, "review", return_value={"status": "new", "history": []})):
            view = AppTest.from_file("app.py", default_timeout=15)
            view.session_state["ingestion_id"] = "ingestion-1"
            view.run()
            view.radio(key="page_nav").set_value("Investigation").run()
            self.assertFalse(view.exception)
            self.assertIn("Provider unavailable", [item.value for item in view.warning])

    def test_pdf_bytes(self):
        data = build_pdf({
            "run_id": "synthetic", "report": {
                "incident_id": "synthetic", "overview": {"severity": "high"},
                "response": {"executive_summary": "Authentication <review>", "recommendations": []},
                "investigation": {"findings": [], "attack_chain": []},
                "timeline": [], "knowledge": [],
            },
        })
        self.assertTrue(data.startswith(b"%PDF-"))
        self.assertIn(b"%%EOF", data)


if __name__ == "__main__":
    unittest.main()
