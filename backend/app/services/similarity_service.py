from threading import Lock

from qdrant_client import models

from app.core.config import settings
from app.rag.embeddings import get_embeddings
from app.rag.vector_store import get_qdrant_client

COLLECTION = f"{settings.QDRANT_COLLECTION}_incidents"
INDEX_LOCK = Lock()


def indexed_profile(report):
    return {
        "category": report["overview"]["incident_type"] or "unknown",
        "rules": sorted({rule["rule_id"] for rule in report.get("detection", {}).get("rules", [])}),
        "mitre": sorted({item["technique_id"] for item in report.get("mitre_mappings", [])}),
    }


def index_incident(run_id, incident_id, report):
    profile = indexed_profile(report)
    representation = " ".join([profile["category"], *profile["rules"], *profile["mitre"]]).replace("_", " ")
    vector = get_embeddings().embed_query(representation)
    client = get_qdrant_client()
    with INDEX_LOCK:
        if not client.collection_exists(COLLECTION):
            client.create_collection(COLLECTION, vectors_config=models.VectorParams(
                size=len(vector), distance=models.Distance.COSINE,
            ))
    client.upsert(COLLECTION, [models.PointStruct(
        id=incident_id, vector=vector, payload={**profile, "run_id": run_id},
    )])


def similar_incidents(incident_id, limit):
    client = get_qdrant_client()
    if not client.collection_exists(COLLECTION):
        return []
    points = client.retrieve(COLLECTION, ids=[incident_id], with_vectors=True)
    if not points:
        return []
    current = points[0]
    result = client.query_points(
        COLLECTION, query=current.vector, limit=limit + 1, with_payload=True,
        score_threshold=settings.rag_min_score,
    )
    return [{
        "incident_id": str(point.id), "run_id": point.payload["run_id"], "score": point.score,
        "category": point.payload["category"],
        "shared_rules": sorted(set(current.payload["rules"]) & set(point.payload["rules"])),
        "shared_mitre": sorted(set(current.payload["mitre"]) & set(point.payload["mitre"])),
    } for point in result.points if str(point.id) != incident_id][:limit]
