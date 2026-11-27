from langchain_core.tools import tool

from app.services.rag_service import rag_service
from app.rag.mitre_service import mitre_service


@tool
def search_threat_intelligence(
    query: str,
) -> str:
    """
    Search the cybersecurity knowledge base for
    relevant attack behavior, indicators,
    investigation guidance and remediation.
    """

    return rag_service.build_context(
        query=query,
        top_k=6,
    )


@tool
def search_mitre_techniques(
    query: str,
) -> str:
    """
    Search MITRE ATT&CK-oriented knowledge
    for techniques related to observed behavior.
    """

    results = mitre_service.search_techniques(
        query=query,
        top_k=5,
    )

    if not results:
        return "No relevant MITRE techniques found."

    output = []

    for index, result in enumerate(
        results,
        start=1,
    ):

        output.append(
            f"""
[MITRE RESULT {index}]

Score:
{result["score"]}

{result["content"]}
"""
        )

    return "\n".join(output)