from app.ml.anomaly_detector import (
    AnomalyDetector,
)
from app.schemas.event import SecurityEvent


class AnomalyService:

    def __init__(self):
        self.detector = AnomalyDetector()

    def analyze(
        self,
        events: list[SecurityEvent],
    ) -> list[SecurityEvent]:

        if not events:
            return events

        # Isolation Forest needs enough samples.
        #
        # For small inputs, use a rule-based
        # fallback.
        if len(events) < 10:
            return self._rule_based_detection(
                events
            )

        self.detector.fit(events)

        return self.detector.predict(events)

    @staticmethod
    def _rule_based_detection(
        events: list[SecurityEvent],
    ) -> list[SecurityEvent]:

        for event in events:

            reasons = []

            if (
                event.event_type
                == "privilege"
            ):
                reasons.append(
                    "Privilege-related activity"
                )

            if (
                event.action
                == "privilege_escalation"
            ):
                reasons.append(
                    "Privilege escalation detected"
                )

            if (
                event.status == "failed"
            ):
                reasons.append(
                    "Failed security operation"
                )

            if event.severity in [
                "high",
                "critical",
            ]:
                reasons.append(
                    f"High severity: "
                    f"{event.severity}"
                )

            event.anomaly_reasons = reasons

            event.is_anomaly = (
                len(reasons) >= 2
            )

            event.anomaly_score = float(
                len(reasons)
            )

        return events