from typing import Literal
from pydantic import BaseModel


class EvidenceStatement(BaseModel):
    description: str
    event_ids: list[str]


class TriageResult(BaseModel):
    summary: str
    classification: str
    severity_justification: str
    indicators: list[EvidenceStatement]
    benign_explanations: list[str]
    missing_evidence: list[str]
    questions: list[str]


class InvestigationResult(BaseModel):
    summary: str
    findings: list[EvidenceStatement]
    hypotheses: list[EvidenceStatement]
    attack_chain: list[EvidenceStatement]
    source_ids: list[str]
    potential_impact: str
    alternative_explanations: list[str]
    missing_evidence: list[str]
    uncertainty: str


class Recommendation(BaseModel):
    title: str
    description: str
    phase: Literal["immediate", "short_term", "long_term"]
    priority: Literal["high", "medium", "low"]
    reason: str
    event_ids: list[str]
    operational_impact: str
    human_approval_required: bool


class ResponseResult(BaseModel):
    executive_summary: str
    recommendations: list[Recommendation]
