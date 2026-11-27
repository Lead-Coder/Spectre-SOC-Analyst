from collections import defaultdict
from datetime import datetime, timedelta, timezone
from uuid import NAMESPACE_URL, uuid5

from app.core.config import settings
from app.schemas.event import SecurityEvent
from app.schemas.incident import IncidentCandidate


class EventCorrelator:
    def create_incidents(self, events: list[SecurityEvent]) -> list[IncidentCandidate]:
        groups = defaultdict(list)
        for event in events:
            if event.event_type == "authentication" and event.timestamp and event.source_ip:
                groups[event.source_ip].append(event)

        incidents, covered = [], set()
        window = timedelta(seconds=settings.correlation_window_seconds)
        for group in groups.values():
            ordered = sorted(group, key=lambda event: event.timestamp)
            batch = []
            for event in ordered:
                if batch and event.timestamp - batch[0].timestamp > window:
                    self._evaluate(batch, incidents, covered)
                    batch = []
                batch.append(event)
            self._evaluate(batch, incidents, covered)

        for event in events:
            observation = self._explicit_observation(event)
            if observation:
                rule_id, impact = observation
                rule = self._match(rule_id, [event], impact)
                incidents.append(self._candidate([event], [rule]))
                covered.add(event.event_id)

        uncovered = [event for event in events if event.is_anomaly and event.event_id not in covered]
        anomaly_groups = defaultdict(list)
        for event in uncovered:
            if event.timestamp and (event.username or event.hostname):
                key = (event.event_type, event.username, event.hostname, event.source_ip,
                       int(event.timestamp.timestamp()) // settings.correlation_window_seconds)
            else:
                key = (event.event_id,)
            anomaly_groups[key].append(event)
        incidents.extend(self._candidate(group, []) for group in anomaly_groups.values())
        return incidents

    @staticmethod
    def _explicit_observation(event):
        metadata = event.raw_data or {}
        if event.status not in {"success", "allowed"}:
            return None
        if (
            event.event_type == "network" and metadata.get("direction") == "outbound"
            and event.destination_ip and type(metadata.get("bytes_sent")) is int
            and metadata["bytes_sent"] >= settings.outbound_bytes_threshold
        ):
            return "large_outbound_transfer", 48
        if event.event_type in {"application", "privilege"} and metadata.get("action") == event.action:
            return {
                "logging_disabled": ("logging_disabled", 65),
                "admin_role_granted": ("admin_role_granted", 55),
                "service_registered": ("service_registered", 42),
            }.get(event.action)
        return None

    def _evaluate(self, events, incidents, covered):
        by_account = defaultdict(list)
        failed = []
        rules = []
        for event in events:
            if event.status == "failed" and event.username:
                failed.append(event)
                by_account[event.username].append(event)
            if event.status == "success":
                prior = [item for item in by_account.get(event.username, []) if item.timestamp < event.timestamp]
                if len(prior) >= settings.auth_failure_threshold:
                    rules.append(self._match("success_after_failures", [*prior, event], 65))
        for attempts in by_account.values():
            if len(attempts) >= settings.auth_failure_threshold:
                rules.append(self._match("repeated_auth_failures", attempts, 42))
        sprayed = [attempts[0] for attempts in by_account.values()]
        if len(sprayed) >= settings.spray_account_threshold:
            rules.append(self._match("possible_password_spray", failed, 50))
        if rules:
            matched = {event_id for rule in rules for event_id in rule["event_ids"]}
            if len(sprayed) >= settings.spray_account_threshold:
                incidents.append(self._candidate([event for event in events if event.event_id in matched], rules))
            else:
                for username in sorted(by_account):
                    account_ids = {event.event_id for event in events if event.username == username}
                    account_rules = [rule for rule in rules if set(rule["event_ids"]) <= account_ids]
                    if account_rules:
                        incidents.append(self._candidate(
                            [event for event in events if event.event_id in account_ids & matched], account_rules,
                        ))
            covered.update(matched)

    @staticmethod
    def _match(rule_id, events, impact):
        explanation = {
            "success_after_failures": "A success followed repeated failures for the same account and source.",
            "repeated_auth_failures": "Repeated failures shared the same source and account.",
            "logging_disabled": "Audit telemetry records a successful change that disabled logging.",
            "admin_role_granted": "Audit telemetry records a successful administrative role grant.",
            "service_registered": "Audit telemetry records a successful service registration.",
            "large_outbound_transfer": "Allowed outbound activity exceeded the configured byte threshold.",
            "possible_password_spray": "Failures from one source targeted multiple accounts.",
        }[rule_id]
        return {"rule_id": rule_id, "event_ids": [event.event_id for event in events],
                "explanation": explanation, "impact": impact,
                "entities": {
                    field: sorted({getattr(event, field) for event in events if getattr(event, field)})
                    for field in ("username", "source_ip", "destination_ip", "hostname")
                }}

    @staticmethod
    def _candidate(events, rules):
        ids = sorted(event.event_id for event in events)
        timestamps = sorted(event.timestamp for event in events if event.timestamp)
        sources = sorted({event.source_ip for event in events if event.source_ip})
        users = sorted({event.username for event in events if event.username})
        hosts = sorted({event.hostname for event in events if event.hostname})
        score = max((event.anomaly_score or 0 for event in events), default=0)
        impact = max((rule["impact"] for rule in rules), default=15)
        breakdown = {"ml": round(15 * min(1, max(0, score)), 2),
                     "rule": round(impact * .65, 2) if rules else 0,
                     "impact": round(impact * .25, 2),
                     "corroboration": min(12, len(ids) * 2),
                     "evidence_quality": round(8 * len(timestamps) / len(ids), 2)}
        risk = min(100, round(sum(breakdown.values()), 2))
        severity = "high" if impact >= 65 else "medium" if rules else "informational"
        category = max(rules, key=lambda rule: rule["impact"])["rule_id"] if rules else "anomalous_activity"
        detection = {"risk_score": risk, "breakdown": breakdown,
                     "confidence": "corroborated" if rules else "limited",
                     "rules": rules, "first_observed": timestamps[0].isoformat() if timestamps else None,
                     "last_observed": timestamps[-1].isoformat() if timestamps else None}
        return IncidentCandidate(
            incident_id=str(uuid5(NAMESPACE_URL, "soc-incident:" + ",".join(ids))),
            created_at=datetime.now(timezone.utc), status="candidate", severity=severity,
            event_count=len(events), suspicious_event_count=len(events), source_ips=sources,
            usernames=users, hostnames=hosts, events=events, anomaly_score=score,
            incident_type=category, summary=category.replace("_", " ").capitalize(),
            evidence=[rule["explanation"] for rule in rules], detection=detection,
        )
