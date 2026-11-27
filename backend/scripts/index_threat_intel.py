from app.rag.document_loader import (
    load_knowledge_documents,
    split_documents,
)

from app.rag.vector_store import (
    create_vector_store,
)


def main():

    print(
        "\nLoading threat intelligence "
        "documents..."
    )

    documents = load_knowledge_documents()

    print(
        f"Loaded {len(documents)} "
        "documents."
    )

    chunks = split_documents(
        documents
    )

    print(
        f"Created {len(chunks)} chunks."
    )

    print(
        "Creating Qdrant collection "
        "and embeddings..."
    )

    create_vector_store(
        chunks
    )

    print(
        "\nThreat intelligence indexing "
        "completed successfully."
    )


if __name__ == "__main__":
    main()