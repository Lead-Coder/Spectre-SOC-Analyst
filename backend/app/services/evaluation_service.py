"""Evaluate event-level flagging on the bundled synthetic fixture."""
import json
from pathlib import Path
from time import perf_counter

from app.services.anomaly_service import AnomalyService
from app.services.correlation_service import EventCorrelator
from app.services.normalization_service import LogNormalizer
from app.services.parser_service import LogParser


def scores(detected, expected, size):
    tp, fp, fn = len(detected & expected), len(detected - expected), len(expected - detected)
    tn = size - tp - fp - fn

    def ratio(a, b):
        return a / b if b else None

    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": ratio(tp, tp + fp), "recall": ratio(tp, tp + fn),
            "f1": ratio(2 * tp, 2 * tp + fp + fn), "accuracy": ratio(tp + tn, size),
            "false_positive_rate": ratio(fp, fp + tn), "false_negative_rate": ratio(fn, fn + tp)}


def evaluate_detection():
    start = perf_counter()
    directory = Path(__file__).resolve().parents[2] / "scripts"
    events = LogNormalizer().normalize(LogParser().parse_file(str(directory / "sample_security.json")))
    analyzed = AnomalyService().analyze(events)
    candidates = EventCorrelator().create_incidents(analyzed)
    groups = {
        "Isolation Forest": {event.event_id for event in analyzed if event.is_anomaly},
        "Rules": {event.event_id for candidate in candidates if candidate.detection["rules"]
                  for event in candidate.events},
        "Hybrid": {event.event_id for candidate in candidates for event in candidate.events},
    }
    labels = json.loads((directory / "sample_ground_truth.json").read_text(encoding="utf-8"))
    sources = {labels["auth_sequence"], labels["spray"], labels["outbound"]}
    expected = {event.event_id for event in events if event.source_ip in sources}
    return {"events": len(events), "candidates": len(candidates),
            "methods": [{"method": name, **scores(group, expected, len(events))}
                        for name, group in groups.items()],
            "detection_seconds": round(perf_counter() - start, 3)}
