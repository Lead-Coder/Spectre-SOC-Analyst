import logging
from datetime import datetime, timezone
from time import perf_counter
from uuid import uuid4

from app.ai.evidence import provider_context
from app.ai.investigation_graph import investigation_graph
from app.core.config import settings
from app.core.database import SessionLocal
from app.models.incident import IncidentModel
from app.models.investigation import InvestigationRun
from app.services.similarity_service import index_incident
from app.rag.mitre_service import observed_mappings
from app.repositories.investigation_repository import repository

logger = logging.getLogger(__name__)
EVENT_FIELDS = (
    "event_id", "event_type", "action", "status", "username", "source_ip", "destination_ip",
    "hostname", "resource", "severity", "anomaly_score", "is_anomaly", "anomaly_reasons",
)
ENTITY_FIELDS = ("username", "source_ip", "destination_ip", "hostname", "resource")


def serialize_run(run):
    return {
        "run_id": run.run_id, "incident_id": run.incident_id, "status": run.status,
        "created_at": run.created_at, "completed_at": run.completed_at, **(run.result or {}),
    }


def build_evidence(events):
    evidence, timeline = [], []
    nodes, edges = {}, []
    for event in events:
        row = {key: getattr(event, key) for key in EVENT_FIELDS}
        row["timestamp"] = event.timestamp.isoformat() if event.timestamp else None
        evidence.append(row)
        event_id = event.event_id
        entities = {key: row[key] for key in ENTITY_FIELDS if row[key]}
        timeline.append({
            "event_id": event_id, "timestamp": row["timestamp"], "category": event.event_type,
            "description": event.action or event.event_type, "entities": entities,
            "severity": event.severity, "detection_reasons": event.anomaly_reasons or [],
            "observed": True,
        })
        nodes[event_id] = {"id": event_id, "type": "event", "label": event.action or event.event_type}
        for field, value in entities.items():
            entity_id = f"{field}:{value}"
            nodes[entity_id] = {"id": entity_id, "type": field, "label": value}
            edges.append({"source": event_id, "target": entity_id, "type": field, "observed": True})
    return evidence, timeline, {"nodes": list(nodes.values()), "edges": edges}


def add_inferred_stages(graph, stages):
    for index, stage in enumerate(stages):
        stage_id = f"inferred-stage:{index}"
        graph["nodes"].append({
            "id": stage_id, "type": "attack_stage", "label": stage["description"], "observed": False,
        })
        graph["edges"].extend({
            "source": event_id, "target": stage_id, "type": "supports_inference", "observed": False,
        } for event_id in stage["event_ids"])


def create_run(db, incident_id):
    incident = db.query(IncidentModel).filter_by(incident_id=incident_id).with_for_update().first()
    if incident is None:
        raise LookupError("Incident not found.")
    if db.query(InvestigationRun).filter(
        InvestigationRun.incident_id == incident_id,
        InvestigationRun.status.in_(("queued", "running")),
    ).first():
        raise RuntimeError("Investigation already active.")
    run = InvestigationRun(run_id=str(uuid4()), incident_id=incident_id, status="queued")
    db.add(run)
    db.flush()
    result = serialize_run(run)
    db.commit()
    return result


def execute_run(run_id):
    start = perf_counter()
    with SessionLocal() as db:
        run = db.get(InvestigationRun, run_id)
        if not run or run.status != "queued":
            return
        run.status = "running"
        db.commit()
        try:
            incident = repository.get_incident_by_id(db, run.incident_id)
            events, timeline, attack_graph = build_evidence(repository.get_incident_events(db, incident))
            overview = {key: getattr(incident, key) for key in (
                "incident_id", "incident_type", "severity", "event_count", "suspicious_event_count",
                "anomaly_score", "evidence", "source_ips", "usernames", "hostnames",
            )}
            # Roll back the read transaction before model requests. Keep original messages and
            # free-form telemetry in the database. Send a bounded, purpose-specific projection.
            context = provider_context(events[:250])
            safe_overview = {key: overview[key] for key in (
                "incident_id", "incident_type", "severity", "event_count", "suspicious_event_count",
                "anomaly_score",
            )}
            scoped_timeline = [
                {"event_id": item["event_id"], "timestamp": item["timestamp"],
                 "category": item["event_type"], "action": item["action"], "observed": True}
                for item in context
            ]
            detection = next((item["detection"] for item in incident.evidence or []
                              if isinstance(item, dict) and "detection" in item), {})
            rules = detection.get("rules", [])
            reviewed = {item["event_id"] for item in context}
            safe_overview["rules"] = [
                {key: rule[key] for key in ("rule_id", "event_ids", "explanation", "impact")}
                for rule in rules if set(rule["event_ids"]) <= reviewed
            ]
            safe_overview["risk_score"] = detection.get("risk_score")
            db.rollback()
            result = investigation_graph.invoke({
                "run_id": run_id, "incident": safe_overview, "events": context,
                "timeline": scoped_timeline, "errors": [], "timings": {}, "status": "running",
            })
            report = result.get("final_report")
            if report:
                add_inferred_stages(attack_graph, report["investigation"]["attack_chain"])
                report["mitre_mappings"] = observed_mappings(rules)
                report["detection"] = detection
                report.update(overview=overview, evidence=events, timeline=timeline, attack_graph=attack_graph,
                              evidence_scope={"reviewed": len(context), "available": len(events)})
            run.status = result["status"]
            run.result = {key: result[key] for key in (
                "triage", "investigation", "response", "validation", "errors", "timings",
            ) if key in result}
            run.result = {
                **run.result, "report": report,
                "duration_seconds": perf_counter() - start, "model": settings.LLM_MODEL,
                "prompt_version": "1",
            }
        except Exception as error:
            db.rollback()
            logger.error("investigation_failed run_id=%s error_type=%s", run_id, type(error).__name__)
            run.status = "failed"
            run.result = {"errors": ["Could not complete investigation."]}
        run.completed_at = datetime.now(timezone.utc)
        indexable_report = run.result.get("report") if run.status == "completed" else None
        incident_id = run.incident_id
        db.commit()
        if indexable_report:
            try:
                index_incident(run_id, incident_id, indexable_report)
            except Exception as error:
                logger.warning("similarity_index_failed run_id=%s error_type=%s",
                               run_id, type(error).__name__)
