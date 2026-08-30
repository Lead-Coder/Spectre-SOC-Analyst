from collections import defaultdict
from datetime import datetime, timezone
from uuid import uuid4

from app.schemas.event import SecurityEvent
from app.schemas.incident import (
    IncidentCandidate,
)


class EventCorrelator:

    def create_incidents(
        self,
        events: list[SecurityEvent],
    ) -> list[IncidentCandidate]:

        if not events:
            return []

        groups = self._group_events(events)

        incidents = []

        for group_events in groups.values():

            incident = (
                self._analyze_group(
                    group_events
                )
            )

            if incident:
                incidents.append(incident)

        return incidents

    @staticmethod
    def _group_events(
        events: list[SecurityEvent],
    ) -> dict[str, list[SecurityEvent]]:

        groups = defaultdict(list)

        for event in events:

            key = (
                event.source_ip
                or event.username
                or event.hostname
                or "unknown"
            )

            groups[key].append(event)

        return groups

    def _analyze_group(
        self,
        events: list[SecurityEvent],
    ) -> IncidentCandidate | None:

        if not events:
            return None

        events = sorted(
            events,
            key=lambda event: (
                event.timestamp
                or datetime.min.replace(
                    tzinfo=timezone.utc
                )
            ),
        )

        evidence = []

        failed_logins = [
            event
            for event in events
            if (
                event.event_type
                == "authentication"
                and event.status
                == "failed"
            )
        ]

        successful_logins = [
            event
            for event in events
            if (
                event.event_type
                == "authentication"
                and event.status
                == "success"
            )
        ]

        privilege_events = [
            event
            for event in events
            if (
                event.event_type
                == "privilege"
                or event.action
                == "privilege_escalation"
            )
        ]

        resource_events = [
            event
            for event in events
            if (
                event.event_type
                == "resource_access"
            )
        ]

        anomaly_events = [
            event
            for event in events
            if event.is_anomaly
        ]

        incident_type = None
        severity = "low"

        # ---------------------------
        # Credential compromise
        # ---------------------------

        if (
            len(failed_logins) >= 3
            and successful_logins
        ):

            incident_type = (
                "possible_credential_compromise"
            )

            severity = "medium"

            evidence.append(
                f"{len(failed_logins)} failed "
                "login attempts detected"
            )

            evidence.append(
                "Successful login detected "
                "after failed attempts"
            )

        # ---------------------------
        # Privilege escalation
        # ---------------------------

        if privilege_events:

            if severity == "low":
                severity = "medium"

            evidence.append(
                f"{len(privilege_events)} "
                "privilege-related event(s) "
                "detected"
            )

            if incident_type:
                incident_type = (
                    "credential_compromise_with_"
                    "privilege_escalation"
                )
            else:
                incident_type = (
                    "possible_privilege_escalation"
                )

        # ---------------------------
        # Resource access
        # ---------------------------

        if resource_events:

            evidence.append(
                f"{len(resource_events)} "
                "resource access event(s) detected"
            )

        # ---------------------------
        # Strong attack chain
        # ---------------------------

        if (
            len(failed_logins) >= 3
            and successful_logins
            and privilege_events
        ):

            incident_type = (
                "possible_account_compromise_"
                "and_privilege_escalation"
            )

            severity = "high"

            evidence.append(
                "Attack chain detected: "
                "failed authentication → "
                "successful authentication → "
                "privilege escalation"
            )

        # ---------------------------
        # Anomaly escalation
        # ---------------------------

        if len(anomaly_events) >= 3:

            if severity == "low":
                severity = "medium"

            evidence.append(
                f"{len(anomaly_events)} "
                "anomalous event(s) detected"
            )

        # ---------------------------
        # Determine whether incident
        # exists
        # ---------------------------

        is_incident = (
            incident_type is not None
            or len(anomaly_events) >= 2
        )

        if not is_incident:
            return None

        return IncidentCandidate(
            incident_id=str(uuid4()),

            created_at=datetime.now(
                timezone.utc
            ),

            status="candidate",

            severity=severity,

            event_count=len(events),

            suspicious_event_count=len(
                anomaly_events
            ),

            source_ips=self._unique_values(
                events,
                "source_ip",
            ),

            usernames=self._unique_values(
                events,
                "username",
            ),

            hostnames=self._unique_values(
                events,
                "hostname",
            ),

            events=events,

            anomaly_score=self._average_score(
                anomaly_events
            ),

            incident_type=incident_type,

            summary=self._generate_summary(
                incident_type,
                severity,
                len(events),
            ),

            evidence=evidence,
        )

    @staticmethod
    def _unique_values(
        events: list[SecurityEvent],
        attribute: str,
    ) -> list[str]:

        return sorted(
            {
                getattr(event, attribute)
                for event in events
                if getattr(event, attribute)
            }
        )

    @staticmethod
    def _average_score(
        events: list[SecurityEvent],
    ) -> float | None:

        scores = [
            event.anomaly_score
            for event in events
            if event.anomaly_score
            is not None
        ]

        if not scores:
            return None

        return round(
            sum(scores) / len(scores),
            4,
        )

    @staticmethod
    def _generate_summary(
        incident_type: str | None,
        severity: str,
        event_count: int,
    ) -> str:

        incident_label = (
            incident_type.replace("_", " ")
            if incident_type
            else "suspicious activity"
        )

        return (
            f"Detected {incident_label} "
            f"with {severity} severity "
            f"based on {event_count} "
            "correlated events."
        )