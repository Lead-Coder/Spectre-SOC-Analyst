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
            status_code=500,
            detail=str(error),
        )