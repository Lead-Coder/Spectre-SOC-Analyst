from datetime import datetime, timezone
import json
from ipaddress import ip_address
from typing import Any
from uuid import NAMESPACE_URL, uuid5

from app.schemas.event import SecurityEvent


class LogNormalizer:

    def normalize(
        self,
        raw_events: list[dict[str, Any]],
        source: str = "unknown",
    ) -> list[SecurityEvent]:

        normalized = []
        seen = set()

        for raw_event in raw_events:
            if not raw_event:
                continue
            event = self._normalize_event(raw_event, source)
            if event.event_id not in seen:
                normalized.append(event)
                seen.add(event.event_id)

        return normalized

    def _normalize_event(
        self,
        raw_event: dict[str, Any],
        source: str,
    ) -> SecurityEvent:

        original = raw_event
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
                raw_event.get("time", raw_event.get("TimeCreated")),
            )
        )

        windows_id = str(raw_event.get("EventID", raw_event.get("event_id", "")))
        if windows_id in {"4624", "4625"}:
            raw_event = {
                **raw_event,
                "event_type": "authentication", "action": "login",
                "status": "success" if windows_id == "4624" else "failed",
            }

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
            event_id=str(uuid5(NAMESPACE_URL, json.dumps(raw_event, sort_keys=True, ensure_ascii=False))),
            timestamp=timestamp,
            source=source,
            event_type=event_type,
            action=action,
            status=status,
            username=self._get_value(
                raw_event,
                ["username", "user", "account", "TargetUserName"],
            ),
            source_ip=self._ip(self._get_value(raw_event, ["source_ip", "src_ip", "ip", "IpAddress"])),
            destination_ip=self._ip(self._get_value(raw_event, ["destination_ip", "dst_ip"])),
            source_port=self._port(self._get_value(raw_event, ["source_port", "src_port", "IpPort"])),
            destination_port=self._port(self._get_value(raw_event, ["destination_port", "dst_port"])),
            hostname=self._get_value(
                raw_event,
                ["hostname", "host", "server", "Computer"],
            ),
            resource=self._get_value(
                raw_event,
                ["resource", "path", "file"],
            ),
            message=message,
            severity=severity,
            raw_data=original,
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
    def _port(value):
        try:
            port = int(value)
            return port if 0 <= port <= 65535 else None
        except (TypeError, ValueError):
            return None

    @staticmethod
    def _ip(value):
        try:
            return str(ip_address(value))
        except ValueError:
            return None

    @staticmethod
    def _parse_timestamp(value: Any) -> datetime | None:
        if not value:
            return None
        try:
            timestamp = value if isinstance(value, datetime) else datetime.fromisoformat(str(value))
            if timestamp.tzinfo is None:
                timestamp = timestamp.replace(tzinfo=timezone.utc)
            return timestamp.astimezone(timezone.utc)
        except (ValueError, OverflowError):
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