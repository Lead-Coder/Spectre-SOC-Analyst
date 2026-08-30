from uuid import uuid4

from app.schemas.event import SecurityEvent

from app.services.anomaly_service import (
    AnomalyService,
)

from app.services.correlation_service import (
    EventCorrelator,
)

from app.services.incident_store import (
    incident_store,
)

from app.services.normalization_service import (
    LogNormalizer,
)

from app.services.parser_service import (
    LogParser,
)


class IngestionService:

    def __init__(self):

        self.parser = LogParser()

        self.normalizer = LogNormalizer()

        self.anomaly_service = AnomalyService()

        self.correlator = EventCorrelator()

    def process_file(
        self,
        file_path: str,
        source: str,
    ) -> tuple[
        str,
        list[SecurityEvent],
    ]:

        raw_events = (
            self.parser.parse_file(
                file_path
            )
        )

        return self._process_events(
            raw_events,
            source,
        )

    def process_text(
        self,
        content: str,
        source: str = "manual_input",
    ) -> tuple[
        str,
        list[SecurityEvent],
    ]:

        raw_events = (
            self.parser.parse_text_content(
                content
            )
        )

        return self._process_events(
            raw_events,
            source,
        )

    def _process_events(
        self,
        raw_events: list[dict],
        source: str,
    ) -> tuple[
        str,
        list[SecurityEvent],
    ]:

        ingestion_id = str(uuid4())

        # --------------------------
        # 1. Normalize
        # --------------------------

        events = self.normalizer.normalize(
            raw_events,
            source=source,
        )

        # --------------------------
        # 2. Detect anomalies
        # --------------------------

        events = (
            self.anomaly_service.analyze(
                events
            )
        )

        # --------------------------
        # 3. Correlate incidents
        # --------------------------

        incidents = (
            self.correlator.create_incidents(
                events
            )
        )

        # --------------------------
        # 4. Store temporarily
        # --------------------------

        incident_store.save_events(
            ingestion_id,
            events,
        )

        incident_store.save_incidents(
            ingestion_id,
            incidents,
        )

        return ingestion_id, events