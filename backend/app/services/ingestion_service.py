from pathlib import Path
from uuid import uuid4

from app.schemas.event import SecurityEvent
from app.services.normalization_service import LogNormalizer
from app.services.parser_service import LogParser


class IngestionService:

    def __init__(self):
        self.parser = LogParser()
        self.normalizer = LogNormalizer()

    def process_file(
        self,
        file_path: str,
        source: str,
    ) -> tuple[str, list[SecurityEvent]]:

        raw_events = self.parser.parse_file(file_path)

        events = self.normalizer.normalize(
            raw_events,
            source=source,
        )

        ingestion_id = str(uuid4())

        return ingestion_id, events

    def process_text( self,content: str,source: str = "manual_input",) -> tuple[str, list[SecurityEvent]]:

        raw_events = self.parser.parse_text_content( content)

        events = self.normalizer.normalize( raw_events,source=source,)

        ingestion_id = str(uuid4())

        return ingestion_id, events