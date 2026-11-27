"""Evaluate event-level flagging on the bundled synthetic fixture."""
import json
from pathlib import Path
from time import perf_counter

from app.services.anomaly_service import AnomalyService
from app.services.correlation_service import EventCorrelator
from app.services.normalization_service import LogNormalizer
from app.services.parser_service import LogParser


def main():
    start = perf_counter()
    directory = Path(__file__).resolve().parent
    events = LogNormalizer().normalize(LogParser().parse_file(str(directory / "sample_security.json")))
    candidates = EventCorrelator().create_incidents(AnomalyService().analyze(events))
    detected = {event.event_id for candidate in candidates for event in candidate.events}
    labels = json.loads((directory / "sample_ground_truth.json").read_text(encoding="utf-8"))
    suspicious_sources = {labels["auth_sequence"], labels["spray"], labels["outbound"]}
    expected = {event.event_id for event in events if event.source_ip in suspicious_sources}
    tp = len(detected & expected)
    fp = len(detected - expected)
    fn = len(expected - detected)
    tn = len(events) - tp - fp - fn

    def ratio(numerator, denominator):
        return numerator / denominator if denominator else None

    print(json.dumps({
        "events": len(events), "candidates": len(candidates),
        "tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": ratio(tp, tp + fp),
        "recall": ratio(tp, tp + fn), "f1": ratio(2 * tp, 2 * tp + fp + fn),
        "false_positive_rate": ratio(fp, fp + tn), "false_negative_rate": ratio(fn, fn + tp),
        "detection_seconds": round(perf_counter() - start, 3),
    }, indent=2))


if __name__ == "__main__":
    main()
