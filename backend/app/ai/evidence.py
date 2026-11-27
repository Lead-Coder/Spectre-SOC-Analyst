# Use an allowlist for externally transmitted fields. Analyst-facing evidence is kept locally.
CATEGORIES = {"authentication", "privilege", "network", "resource_access", "web", "application"}
ACTIONS = {
    "login", "logout", "authentication", "privilege_escalation", "network_connection",
    "download", "upload", "delete", "execute", "access", "logging_disabled",
    "admin_role_granted", "service_registered",
}
OUTCOMES = {"success", "failed", "denied", "allowed"}
SEVERITIES = {"informational", "low", "medium", "high", "critical"}


def provider_context(events):
    result = []
    aliases = {}
    for event in events:
        item = {key: event[key] for key in ("event_id", "timestamp", "anomaly_score", "is_anomaly")}
        for key, allowed in (
            ("event_type", CATEGORIES), ("action", ACTIONS), ("status", OUTCOMES), ("severity", SEVERITIES),
        ):
            item[key] = event[key] if event[key] in allowed else None
        for field in ("username", "source_ip", "destination_ip", "hostname", "resource"):
            value = event.get(field)
            if value:
                kind = "ip" if field.endswith("_ip") else field
                key = (kind, value)
                item[field] = aliases.setdefault(key, f"{kind}-{len(aliases) + 1}")
        result.append(item)
    return result
