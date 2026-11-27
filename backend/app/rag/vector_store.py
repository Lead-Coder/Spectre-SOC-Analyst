from atexit import register
from functools import lru_cache
from pathlib import Path

from langchain_qdrant import QdrantVectorStore
from qdrant_client import QdrantClient, models

from app.core.config import BASE_DIR, settings
from app.rag.embeddings import get_embeddings


def get_qdrant_path() -> Path:
    return BASE_DIR / settings.QDRANT_PATH


@lru_cache(maxsize=1)
def get_qdrant_client() -> QdrantClient:
    client = QdrantClient(path=str(get_qdrant_path()))
    register(client.close)
    return client


def collection_exists() -> bool:
    return get_qdrant_client().collection_exists(settings.QDRANT_COLLECTION)


def get_vector_store():
    if not collection_exists():
        raise RuntimeError("Index the threat intelligence corpus first.")
    return QdrantVectorStore(
        client=get_qdrant_client(), collection_name=settings.QDRANT_COLLECTION,
        embedding=get_embeddings(), validate_collection_config=False,
    )


def create_vector_store(documents):
    if not documents:
        raise ValueError("No knowledge documents found.")
    client = get_qdrant_client()
    if not collection_exists():
        dimension = len(get_embeddings().embed_query("embedding dimension"))
        client.create_collection(
            settings.QDRANT_COLLECTION,
            vectors_config=models.VectorParams(size=dimension, distance=models.Distance.COSINE),
        )
    store = get_vector_store()
    unique = {document.metadata["chunk_id"]: document for document in documents}
    existing = {str(point.id) for point in client.retrieve(
        settings.QDRANT_COLLECTION, ids=list(unique), with_payload=False,
    )}
    pending = {key: value for key, value in unique.items() if key not in existing}
    if pending:
        store.add_documents(list(pending.values()), ids=list(pending))
    return store
