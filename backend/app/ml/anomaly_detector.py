from collections import defaultdict, deque
from datetime import timedelta

import numpy as np

from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from app.core.config import settings
from app.schemas.event import SecurityEvent


class AnomalyDetector:
    """Isolation Forest using event and trailing-window behavioral features."""

    def __init__(
        self,
        contamination: float = 0.15,
    ):
        self.model = IsolationForest(
            contamination=contamination,
            random_state=settings.anomaly_seed,
            n_estimators=settings.anomaly_estimators,
        )

        self.scaler = StandardScaler()

        self.is_fitted = False

    def _extract_features(
        self,
        event: SecurityEvent,
    ) -> list[float]:

        timestamp_hour = 0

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

            float(event.timestamp is not None),
            float(event.timestamp is not None and timestamp_hour < 6),
        ]

    def _build_feature_matrix(
        self,
        events: list[SecurityEvent],
    ) -> np.ndarray:

        trailing = [[0.0, 0.0] for _ in events]
        history = defaultdict(deque)
        threshold = timedelta(seconds=settings.correlation_window_seconds)
        ordered = sorted(
            (index for index, event in enumerate(events) if event.timestamp is not None),
            key=lambda index: events[index].timestamp,
        )
        for index in ordered:
            event = events[index]
            if event.event_type != "authentication" or not event.username or not event.source_ip:
                continue
            queue = history[(event.username, event.source_ip)]
            while queue and event.timestamp - queue[0] > threshold:
                queue.popleft()
            trailing[index] = [float(len(queue)), float(event.status == "success" and
                                                       len(queue) >= settings.auth_failure_threshold)]
            if event.status == "failed":
                queue.append(event.timestamp)
        return np.array([
            self._extract_features(event) + values for event, values in zip(events, trailing)
        ], dtype=float)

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

        self.baseline = np.median(X, axis=0)
        self.variable = np.any(np.ptp(X, axis=0) > 0)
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

        if not self.variable:
            return events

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

            event.is_anomaly = bool(prediction == -1)

            # Convert so higher number means
            # more suspicious.
            event.anomaly_score = float(-score)

        feature_names = (
            "authentication", "privilege", "network", "resource_access", "failed", "success",
            "privilege_escalation", "source_ip_present", "username_present", "hostname_present",
            "medium_severity", "high_severity", "critical_severity", "timestamp_present", "UTC_before_06",
            "same_account_source_recent_failures", "success_after_repeated_failures",
        )
        for event, row in zip(events, X):
            if event.is_anomaly:
                event.anomaly_reasons = [
                    f"Within-ingestion comparison (not model attribution): {name}={value:g}, median={baseline:g}"
                    for name, value, baseline in zip(feature_names, row, self.baseline) if value != baseline
                ]

        return events
