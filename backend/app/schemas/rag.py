from typing import Literal

from pydantic import (
    BaseModel,
    Field,
)


class ThreatIntelQueryRequest(
    BaseModel
):

    query: str = Field(
        min_length=3,
        description=(
            "Cybersecurity investigation "
            "query."
        ),
    )

    knowledge_type: Literal["general", "mitre"] | None = None

    top_k: int = Field(
        default=5,
        ge=1,
        le=10,
    )


class ThreatIntelResult(
    BaseModel
):

    content: str

    metadata: dict

    score: float


class ThreatIntelQueryResponse(
    BaseModel
):

    query: str

    result_count: int

    results: list[
        ThreatIntelResult
    ]