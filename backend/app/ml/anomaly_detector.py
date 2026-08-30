import numpy as np

from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from app.schemas.event import SecurityEvent


class AnomalyDetector:
    """
    Isolation Forest based anomaly detector.

    This version uses simple event-level features.

    Later versions will include temporal and
    behavioral features such as:

    - failed logins in time window
    - login frequency
    - unique IP count
    - new IP detection
    - off-hours activity
    """

    def __init__(
        self,
        contamination: float = 0.15,
    ):
        self.model = IsolationForest(
            contamination=contamination,
            random_state=42,
            n_estimators=200,
        )

        self.scaler = StandardScaler()

        self.is_fitted = False

    def _extract_features(
        self,
        event: SecurityEvent,
    ) -> list[float]:

        timestamp_hour = 12

        if event.timestamp:
            timestamp_hour = event.timestamp.hour

        return [
            float(
                event.event_type == "authentication"
            ),

            float(
                event.event_type == "privilege"
            ),

            float(
                event.event_type == "network"
            ),

            float(
                event.event_type == "resource_access"
            ),

            float(
                event.status == "failed"
            ),

            float(
                event.status == "success"
            ),

            float(
                event.action
                == "privilege_escalation"
            ),

            float(
                event.source_ip is not None
            ),

            float(
                event.username is not None
            ),

            float(
                event.hostname is not None
            ),

            float(
                event.severity == "medium"
            ),

            float(
                event.severity == "high"
            ),

            float(
                event.severity == "critical"
            ),

            float(timestamp_hour),
        ]

    def _build_feature_matrix(
        self,
        events: list[SecurityEvent],
    ) -> np.ndarray:

        return np.array(
            [
                self._extract_features(event)
                for event in events
            ],
            dtype=float,
        )

    def fit(
        self,
        events: list[SecurityEvent],
    ) -> None:

        if len(events) < 10:
            raise ValueError(
                "At least 10 events are required "
                "for anomaly detection."
            )

        X = self._build_feature_matrix(events)

        X_scaled = self.scaler.fit_transform(X)

        self.model.fit(X_scaled)

        self.is_fitted = True

    def predict(
        self,
        events: list[SecurityEvent],
    ) -> list[SecurityEvent]:

        if not self.is_fitted:
            raise RuntimeError(
                "Anomaly detector has not been fitted."
            )

        X = self._build_feature_matrix(events)

        X_scaled = self.scaler.transform(X)

        predictions = self.model.predict(
            X_scaled
        )

        scores = self.model.decision_function(
            X_scaled
        )

        for event, prediction, score in zip(
            events,
            predictions,
            scores,
        ):

            event.is_anomaly = prediction == -1

            # Convert so higher number means
            # more suspicious.
            event.anomaly_score = float(-score)

            event.anomaly_reasons = (
                self._generate_reasons(event)
            )

        return events

    @staticmethod
    def _generate_reasons(
        event: SecurityEvent,
    ) -> list[str]:

        reasons = []

        if event.status == "failed":
            reasons.append(
                "Failed security operation"
            )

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

        if event.severity in [
            "high",
            "critical",
        ]:
            reasons.append(
                f"High severity event: "
                f"{event.severity}"
            )

        if event.is_anomaly:
            reasons.append(
                "Isolation Forest classified "
                "this event as anomalous"
            )

        return reasons