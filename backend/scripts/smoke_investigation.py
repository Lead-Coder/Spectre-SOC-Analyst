"""Run the three model stages on synthetic evidence using the configured provider."""
import json

from app.ai.evidence import provider_context
from app.ai.investigation_graph import investigation_graph
from scripts.test_phase_one import authentication_logs


def main():
    events = provider_context([
        {**event, "event_id": f"fixture-{index}", "anomaly_score": None, "is_anomaly": False,
         "severity": "low"}
        for index, event in enumerate(authentication_logs())
    ])
    result = investigation_graph.invoke({
        "run_id": "synthetic-smoke", "events": events, "timeline": events,
        "incident": {"incident_id": "synthetic-smoke", "incident_type": "success_after_failures"},
        "errors": [], "timings": {}, "status": "running",
    })
    print(json.dumps({key: result[key] for key in ("status", "errors", "timings")}, indent=2))
    if result["status"] != "completed":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
