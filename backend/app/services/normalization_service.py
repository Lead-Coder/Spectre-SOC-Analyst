from datetime import datetime
from typing import Any
from uuid import uuid4

from app.schemas.event import SecurityEvent


class LogNormalizer:

    def normalize(
        self,
        raw_events: list[dict[str, Any]],
        source: str = "unknown",
    ) -> list[SecurityEvent]:

        normalized = []

        for raw_event in raw_events:
            normalized.append(
                self._normalize_event(
                    raw_event,
                    source,
                )
            )

        return normalized

    def _normalize_event(
        self,
        raw_event: dict[str, Any],
        source: str,
    ) -> SecurityEvent:

        message = str(
            raw_event.get(
                "message",
                raw_event.get(
                    "msg",
                    raw_event.get(
                        "log",
                        str(raw_event),
                    ),
                ),
            )
        )

        timestamp = self._parse_timestamp(
            raw_event.get(
                "timestamp",
                raw_event.get("time"),
            )
        )

        event_type = self._detect_event_type(
            message,
            raw_event,
        )

        action = self._detect_action(
            message,
            raw_event,
        )

        status = self._detect_status(
            message,
            raw_event,
        )

        severity = self._detect_severity(
            message,
            raw_event,
        )

        return SecurityEvent(
            event_id=str(uuid4()),
            timestamp=timestamp,
            source=source,
            event_type=event_type,
            action=action,
            status=status,
            username=self._get_value(
                raw_event,
                ["username", "user", "account"],
            ),
            source_ip=self._get_value(
                raw_event,
                ["source_ip", "src_ip", "ip"],
            ),
            destination_ip=self._get_value(
                raw_event,
                ["destination_ip", "dst_ip"],
            ),
            hostname=self._get_value(
                raw_event,
                ["hostname", "host", "server"],
            ),
            resource=self._get_value(
                raw_event,
                ["resource", "path", "file"],
            ),
            message=message,
            severity=severity,
            raw_data=raw_event,
        )

    @staticmethod
    def _get_value(
        data: dict[str, Any],
        keys: list[str],
    ) -> str | None:

        for key in keys:
            value = data.get(key)

            if value is not None:
                return str(value)

        return None

    @staticmethod
    def _parse_timestamp(
        value: Any,
    ) -> datetime | None:

        if not value:
            return None

        if isinstance(value, datetime):
            return value

        try:
            return datetime.fromisoformat(
                str(value).replace("Z", "+00:00")
            )
        except ValueError:
            return None

    @staticmethod
    def _detect_event_type(
        message: str,
        data: dict[str, Any],
    ) -> str:

        explicit = data.get("event_type")

        if explicit:
            return str(explicit).lower()

        message_lower = message.lower()

        if any(
            term in message_lower
            for term in [
                "login",
                "authentication",
                "auth",
                "password",
            ]
        ):
            return "authentication"

        if any(
            term in message_lower
            for term in [
                "sudo",
                "privilege",
                "permission",
                "root",
            ]
        ):
            return "privilege"

        if any(
            term in message_lower
            for term in [
                "network",
                "connection",
                "tcp",
                "udp",
                "firewall",
            ]
        ):
            return "network"

        if any(
            term in message_lower
            for term in [
                "file",
                "directory",
                "resource",
            ]
        ):
            return "resource_access"

        return "unknown"

    @staticmethod
    def _detect_action(
        message: str,
        data: dict[str, Any],
    ) -> str | None:

        if data.get("action"):
            return str(data["action"]).lower()

        message_lower = message.lower()

        action_mapping = {
            "login": "login",
            "logout": "logout",
            "authentication": "authentication",
            "sudo": "privilege_escalation",
            "password": "password_operation",
            "connection": "network_connection",
            "download": "download",
            "upload": "upload",
            "delete": "delete",
            "execute": "execute",
        }

        for keyword, action in action_mapping.items():
            if keyword in message_lower:
                return action

        return None

    @staticmethod
    def _detect_status(
        message: str,
        data: dict[str, Any],
    ) -> str | None:

        if data.get("status"):
            return str(data["status"]).lower()

        message_lower = message.lower()

        if any(
            term in message_lower
            for term in [
                "failed",
                "failure",
                "denied",
                "rejected",
                "invalid",
            ]
        ):
            return "failed"

        if any(
            term in message_lower
            for term in [
                "success",
                "successful",
                "accepted",
                "allowed",
            ]
        ):
            return "success"

        return None

    @staticmethod
    def _detect_severity(
        message: str,
        data: dict[str, Any],
    ) -> str:

        if data.get("severity"):
            return str(data["severity"]).lower()

        message_lower = message.lower()

        if any(
            term in message_lower
            for term in [
                "critical",
                "fatal",
            ]
        ):
            return "critical"

        if any(
            term in message_lower
            for term in [
                "error",
                "attack",
                "breach",
            ]
        ):
            return "high"

        if any(
            term in message_lower
            for term in [
                "warning",
                "suspicious",
            ]
        ):
            return "medium"

        return "low"