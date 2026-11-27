import re
from pathlib import Path
from uuid import NAMESPACE_URL, uuid5

from langchain_core.documents import Document
from langchain_text_splitters import RecursiveCharacterTextSplitter

KNOWLEDGE_DIR = Path(__file__).resolve().parent / "knowledge"


def load_knowledge_documents() -> list[Document]:
    documents = []

    for file_path in sorted(KNOWLEDGE_DIR.glob("*.txt")):

        text = file_path.read_text(
            encoding="utf-8",
            errors="ignore"
        ).strip()

        if not text:
            continue

        match = re.search(r"^Source: (https://\S+)", text, flags=re.MULTILINE)
        documents.append(
            Document(
                page_content=text,
                metadata={
                    "source": file_path.name,
                    "source_url": match[1] if match else None,
                    "document_type": "cybersecurity_knowledge",
                    "document_id": file_path.stem,
                    "title": file_path.stem.replace("_", " ").title(),
                },
            )
        )

    return documents


def split_documents(
    documents: list[Document],
) -> list[Document]:

    splitter = RecursiveCharacterTextSplitter(
        chunk_size=900,
        chunk_overlap=150,
        separators=[
            "\n\n",
            "\n",
            "## ",
            "### ",
            ". ",
            " ",
        ],
    )

    chunks = splitter.split_documents(documents)

    for chunk in chunks:
        document_id = chunk.metadata["document_id"]
        chunk.metadata["chunk_id"] = str(uuid5(NAMESPACE_URL, f"{document_id}:{chunk.page_content}"))
        chunk.metadata["knowledge_type"] = (
            "mitre" if document_id == "mitre_attack_techniques" else "general"
        )

    return chunks


def load_and_split_knowledge() -> list[Document]:

    documents = load_knowledge_documents()

    return split_documents(documents)