from app.schemas.event import SecurityEvent
from app.schemas.incident import (
    IncidentCandidate,
)


class IncidentStore:

    def __init__(self):

        self._events: dict[
            str,
            list[SecurityEvent],
        ] = {}

        self._incidents: dict[
            str,
            list[IncidentCandidate],
        ] = {}

    def save_events(
        self,
        ingestion_id: str,
        events: list[SecurityEvent],
    ) -> None:

        self._events[ingestion_id] = events

    def get_events(
        self,
        ingestion_id: str,
    ) -> list[SecurityEvent]:

        return self._events.get(
            ingestion_id,
            [],
        )

    def save_incidents(
        self,
        ingestion_id: str,
        incidents: list[IncidentCandidate],
    ) -> None:

        self._incidents[
            ingestion_id
        ] = incidents

    def get_incidents(
        self,
        ingestion_id: str,
    ) -> list[IncidentCandidate]:

        return self._incidents.get(
            ingestion_id,
            [],
        )

    def exists(
        self,
        ingestion_id: str,
    ) -> bool:

        return (
            ingestion_id in self._events
        )


incident_store = IncidentStore()