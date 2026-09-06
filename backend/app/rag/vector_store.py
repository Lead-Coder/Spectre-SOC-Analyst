from langchain_qdrant import (
    QdrantVectorStore,
)

from qdrant_client import (
    QdrantClient,
)

from app.core.config import settings
from app.rag.embeddings import (
    get_embeddings,
)


def get_qdrant_client():

    return QdrantClient(
        url=settings.QDRANT_URL
    )


def collection_exists() -> bool:

    client = get_qdrant_client()

    collections = (
        client.get_collections()
    )

    names = [
        collection.name
        for collection in collections.collections
    ]

    return (
        settings.QDRANT_COLLECTION
        in names
    )


def get_vector_store():

    if not collection_exists():

        raise RuntimeError(
            "Threat intelligence collection "
            "does not exist. Run the indexing "
            "script first."
        )

    return (
        QdrantVectorStore.from_existing_collection(
            embeddings=get_embeddings(),
            collection_name=(
                settings.QDRANT_COLLECTION
            ),
            url=settings.QDRANT_URL,
        )
    )


def create_vector_store(
    documents,
):

    return QdrantVectorStore.from_documents(
        documents=documents,
        embedding=get_embeddings(),
        url=settings.QDRANT_URL,
        collection_name=(
            settings.QDRANT_COLLECTION
        ),
    )