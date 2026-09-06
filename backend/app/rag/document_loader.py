from pathlib import Path

from langchain_core.documents import (
    Document,
)

from langchain_text_splitters import (
    RecursiveCharacterTextSplitter,
)


KNOWLEDGE_DIR = (
    Path(__file__).resolve()
    .parent
    / "knowledge"
)


def load_documents() -> list[Document]:

    documents = []

    for file_path in KNOWLEDGE_DIR.glob(
        "*.txt"
    ):

        content = file_path.read_text(
            encoding="utf-8"
        )

        document = Document(
            page_content=content,
            metadata={
                "source": file_path.name,
                "document_type": (
                    "threat_intelligence"
                ),
            },
        )

        documents.append(document)

    return documents


def split_documents(
    documents: list[Document],
) -> list[Document]:

    splitter = (
        RecursiveCharacterTextSplitter(
            chunk_size=700,
            chunk_overlap=120,
        )
    )

    chunks = splitter.split_documents(
        documents
    )

    for index, chunk in enumerate(
        chunks
    ):

        chunk.metadata[
            "chunk_id"
        ] = index

    return chunks