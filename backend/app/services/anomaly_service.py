from app.core.config import settings
from app.ml.anomaly_detector import AnomalyDetector
from app.schemas.event import SecurityEvent


class AnomalyService:
    def analyze(self, events: list[SecurityEvent]) -> list[SecurityEvent]:
        if len(events) < 10:
            return events

        detector = AnomalyDetector(contamination=settings.anomaly_contamination)
        detector.fit(events)
        return detector.predict(events)
