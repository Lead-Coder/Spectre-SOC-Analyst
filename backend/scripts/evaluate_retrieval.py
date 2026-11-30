"""Score MiniLM retrieval against curated source labels in the local corpus."""
import json
from statistics import mean
from time import perf_counter

from app.services.rag_service import rag_service

QUERIES = [
    ("Repeated SSH authentication failures followed by success", "general", {"authentication_attacks"}),
    ("How should an analyst document evidence gaps and approved administrative actions?", "general",
     {"investigation_triage"}),
    ("T1110 brute force failures across accounts", "mitre", {"mitre_attack_techniques"}),
    ("Correlating HTTP status and proxy audit logs", "general", {"web_investigation"}),
    ("Unusual admin role grants and privilege escalation", "general", {"privilege_escalation"}),
]


def main():
    limit = 3
    rows = []
    for query, knowledge, expected in QUERIES:
        start = perf_counter()
        hits = rag_service.search(query, top_k=limit, knowledge_type=knowledge)
        elapsed = perf_counter() - start
        documents = [hit["metadata"].get("document_id") for hit in hits]
        matched = set(documents) & expected
        first = next((position for position, doc in enumerate(documents, 1) if doc in expected), None)
        rows.append({
            "query": query, "expected": sorted(expected), "retrieved": documents,
            "precision_at_k": len(matched) / limit, "recall_at_k": len(matched) / len(expected),
            "hit": bool(first), "reciprocal_rank": 1 / first if first else 0,
            "seconds": round(elapsed, 4),
        })
    print(json.dumps({
        "k": limit, "queries": len(rows), "macro_precision_at_k": mean(row["precision_at_k"] for row in rows),
        "macro_recall_at_k": mean(row["recall_at_k"] for row in rows),
        "hit_rate": mean(row["hit"] for row in rows),
        "mean_reciprocal_rank": mean(row["reciprocal_rank"] for row in rows),
        "mean_seconds": mean(row["seconds"] for row in rows), "results": rows,
    }, indent=2))


if __name__ == "__main__":
    main()
