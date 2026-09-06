from app.rag.vector_store import (
    get_vector_store,
)


class ThreatIntelRAGService:

    def search(
        self,
        query: str,
        top_k: int = 5,
    ) -> list[dict]:

        vector_store = (
            get_vector_store()
        )

        results = (
            vector_store.similarity_search_with_score(
                query=query,
                k=top_k,
            )
        )

        formatted_results = []

        for document, score in results:

            formatted_results.append(
                {
                    "content": (
                        document.page_content
                    ),
                    "metadata": (
                        document.metadata
                    ),
                    "score": float(score),
                }
            )

        return formatted_results


threat_intel_rag_service = (
    ThreatIntelRAGService()
)