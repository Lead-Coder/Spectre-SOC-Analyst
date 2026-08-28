import json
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
                item if isinstance(item, dict) else {"message": str(item)}
                for item in data
            ]

        if isinstance(data, dict):
            if isinstance(data.get("events"), list):
                return [
                    item
                    if isinstance(item, dict)
                    else {"message": str(item)}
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
            line.strip()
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
        fields: dict[str, Any] = {}

        ip_match = re.search(
            r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
            line,
        )

        if ip_match:
            fields["source_ip"] = ip_match.group()

        username_match = re.search(
            r"(?:user|username|account)[=\s:]+([A-Za-z0-9._@-]+)",
            line,
            re.IGNORECASE,
        )

        if username_match:
            fields["username"] = username_match.group(1)

        return fields