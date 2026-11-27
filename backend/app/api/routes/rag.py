from fastapi import (
    APIRouter,
    HTTPException,
)

from app.schemas.rag import (
    ThreatIntelQueryRequest,
    ThreatIntelQueryResponse,
)

from app.services.rag_service import (
    threat_intel_rag_service,
)

from app.rag.vector_store import collection_exists

router = APIRouter(
    prefix="/threat-intelligence",
    tags=["Threat Intelligence RAG"],
)


@router.post(
    "/search",
    response_model=(
        ThreatIntelQueryResponse
    ),
)
def search_threat_intelligence(
    request: ThreatIntelQueryRequest,
):
    try:
        results = (
            threat_intel_rag_service.search(
                query=request.query,
                knowledge_type=request.knowledge_type,
                top_k=request.top_k,
            )
        )

        return {
            "query": request.query,
            "result_count": len(
                results
            ),
            "results": results,
        }

    except Exception as error:

        raise HTTPException(
            status_code=503,
            detail="Threat intelligence search unavailable.",
        )


@router.get("/health")
def rag_health():

    try:
        exists = collection_exists()
    except Exception:
        raise HTTPException(503, "Local Qdrant unavailable.") from None
    return {"status": "ready" if exists else "not_indexed", "collection_exists": exists}
