def build_investigation_query(incident: dict, events: list[dict]) -> str:
    terms = {
        incident["incident_type"] or "security investigation",
        *(rule["explanation"] for rule in incident.get("rules", [])),
        *(event["event_type"] for event in events if event["event_type"]),
        *(event["action"] for event in events if event["action"]),
    }
    return " ".join(sorted(terms))
