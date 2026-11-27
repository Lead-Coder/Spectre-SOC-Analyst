from qdrant_client import models

from app.core.config import settings
from app.rag.vector_store import get_vector_store


class RAGService:
    def search(self, query: str, top_k: int = 6, knowledge_type: str | None = None) -> list[dict]:
        filters = None
        if knowledge_type:
            filters = models.Filter(must=[models.FieldCondition(
                key="metadata.knowledge_type", match=models.MatchValue(value=knowledge_type),
            )])
        return [
            {"content": document.page_content, "metadata": document.metadata, "score": float(score)}
            for document, score in get_vector_store().similarity_search_with_score(
                query, k=top_k, filter=filters, score_threshold=settings.rag_min_score,
            )
        ]

    def build_context(self, query: str, top_k: int = 6) -> str:
        return "\n\n".join(item["content"] for item in self.search(query, top_k))


rag_service = RAGService()
threat_intel_rag_service = rag_service
