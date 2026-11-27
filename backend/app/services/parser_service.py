import json
from datetime import datetime
import re
from pathlib import Path
from typing import Any


SUPPORTED_EXTENSIONS = {".json", ".txt", ".log"}


class LogParser:
    """
    Parses supported cybersecurity log input into
    Python dictionaries or raw log lines.
    """

    def parse_file(self, file_path: str) -> list[dict[str, Any]]:
        path = Path(file_path)

        if path.suffix.lower() not in SUPPORTED_EXTENSIONS:
            raise ValueError(
                f"Unsupported file type: {path.suffix}"
            )

        if path.suffix.lower() == ".json":
            return self._parse_json(path)

        return self._parse_text(path)

    def parse_text_content(
        self,
        content: str,
    ) -> list[dict[str, Any]]:
        return self._parse_text_content(content)

    def _parse_json(
        self,
        path: Path,
    ) -> list[dict[str, Any]]:
        with path.open(
            "r",
            encoding="utf-8",
            errors="replace",
        ) as file:
            data = json.load(file)

        if isinstance(data, list):
            return [
                item if isinstance(item, dict) else {}
                for item in data
            ]

        if isinstance(data, dict):
            if isinstance(data.get("events"), list):
                return [
                    item
                    if isinstance(item, dict)
                    else {}
                    for item in data["events"]
                ]

            return [data]

        raise ValueError(
            "JSON input must contain an object or array."
        )

    def _parse_text(
        self,
        path: Path,
    ) -> list[dict[str, Any]]:
        content = path.read_text(
            encoding="utf-8",
            errors="replace",
        )

        return self._parse_text_content(content)

    def _parse_text_content(
        self,
        content: str,
    ) -> list[dict[str, Any]]:
        lines = [
            line
            for line in content.splitlines()
            if line.strip()
        ]

        events = []

        for line in lines:
            events.append(
                {
                    "message": line,
                    **self._extract_common_fields(line),
                }
            )

        return events

    @staticmethod
    def _extract_common_fields(
        line: str,
    ) -> dict[str, Any]:
        ssh = re.search(
            r"sshd(?:\[\d+\])?: (Failed|Accepted) (?:password|publickey) for (?:invalid user )?(\S+) from (\S+) port (\d+)",
            line,
        )
        iso_prefix = re.match(r"(\d{4}-\d{2}-\d{2}T\S+)\s+(\S+)", line)
        if ssh:
            outcome, user, address, port = ssh.groups()
            fields = {"event_type": "authentication", "action": "login", "username": user,
                      "source_ip": address, "source_port": port,
                      "status": "failed" if outcome == "Failed" else "success"}
            if iso_prefix:
                fields["timestamp"], fields["hostname"] = iso_prefix.groups()
            else:
                syslog = re.match(r"\w{3}\s+\d+ \d\d:\d\d:\d\d\s+(\S+)", line)
                if syslog:
                    fields["hostname"] = syslog.group(1)
            return fields

        access = re.match(r'(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+) [^"]+" (\d{3})', line)
        if access:
            address, timestamp, method, resource, status = access.groups()
            fields = {"source_ip": address, "resource": resource, "event_type": "web",
                      "action": method.lower(), "http_status": int(status)}
            try:
                fields["timestamp"] = datetime.strptime(timestamp, "%d/%b/%Y:%H:%M:%S %z").isoformat()
            except ValueError:
                pass
            return fields

        fields: dict[str, Any] = {}
        firewall = dict(re.findall(r"\b(SRC|DST|SPT|DPT|PROTO)=(\S+)", line))
        if "SRC" in firewall and "DST" in firewall:
            fields.update(source_ip=firewall["SRC"], destination_ip=firewall["DST"],
                          source_port=firewall.get("SPT"), destination_port=firewall.get("DPT"),
                          protocol=firewall.get("PROTO"), event_type="network",
                          action="network_connection")
        if iso_prefix:
            fields["timestamp"] = iso_prefix.group(1)

        ip_match = re.search(
            r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
            line,
        )

        if ip_match and "source_ip" not in fields:
            fields["source_ip"] = ip_match.group()

        username_match = re.search(
            r"(?:user|username|account)[=\s:]+([A-Za-z0-9._@-]+)",
            line,
            re.IGNORECASE,
        )

        if username_match:
            fields["username"] = username_match.group(1)

        return fields