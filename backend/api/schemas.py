from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field
from datetime import datetime, timezone


class SecurityCheckResult(BaseModel):
    is_valid: bool = True
    is_injection: bool = False
    confidence: float = 0.0
    flags: List[str] = Field(default_factory=list)
    retrieved_knowledge: Optional[List[Dict[str, Any]]] = None


class ClassificationResult(BaseModel):
    primary_category: str
    primary_label: str
    confidence: float
    matched_evidence: List[str]
    secondary_categories: List[str]
    mitre_tactic_id: str
    mitre_tactic_name: str
    mitre_technique_ids: List[str]
    is_uncertain: bool


class CommandRequest(BaseModel):
    command: str = Field(..., description="The shell command submitted by the user or attacker")
    session_id: Optional[str] = Field(None, description="Unique session identifier for the terminal connection")


class TerminalResponse(BaseModel):
    session_id: str
    command: str
    output: str
    cwd: str
    user: str
    hostname: str
    prompt: str
    exit_code: int = 0
    handled_by: str = Field("deterministic", description="'deterministic' or 'llm'")
    security: Optional[SecurityCheckResult] = None
    classification: Optional[ClassificationResult] = None
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class SessionInfo(BaseModel):
    session_id: str
    created_at: str
    user: str
    hostname: str
    cwd: str
    command_count: int


class HealthResponse(BaseModel):
    status: str
    timestamp: str
    llm_connected: bool
    llm_model: str
    active_sessions: int
    long_term_memory_records: int = 0


class KnowledgeItemRequest(BaseModel):
    id: str = Field(..., description="Unique knowledge document ID (e.g. ATTACK-CUSTOM-001)")
    document: str = Field(..., description="Textual description of attack sequence, tactic, or deception advice")
    metadata: Optional[Dict[str, Any]] = Field(default_factory=dict, description="Metadata such as category, technique_id, etc.")


class KnowledgeItemResponse(BaseModel):
    id: str
    document: str
    metadata: Dict[str, Any]


class RetrieveRequest(BaseModel):
    query: str = Field(..., description="Query text or attacker command")
    top_k: Optional[int] = Field(3, description="Number of results to retrieve")
    score_threshold: Optional[float] = Field(None, description="Maximum distance threshold")


class RetrieveMatch(BaseModel):
    id: str
    document: str
    metadata: Dict[str, Any]
    distance: float
    similarity_score: float


class RetrieveResponse(BaseModel):
    query: str
    matches: List[RetrieveMatch]
    formatted_context: str


class ClassifyRequest(BaseModel):
    command: str = Field(..., description="The shell command to classify")


class CategoryInfo(BaseModel):
    key: str
    label: str
    mitre_tactic_id: str
    mitre_tactic_name: str
    mitre_technique_ids: List[str]


class CategoryDistributionItem(BaseModel):
    category: str
    count: int


class IndicatorResponse(BaseModel):
    type: str
    value: str
    context: str
    command: str
    confidence: float


class CTIReportResponse(BaseModel):
    session_id: str
    threat_level: str
    threat_score: float
    total_commands: int
    attack_progression: str
    tactics_observed: List[str]
    techniques: List[Dict[str, Any]]
    indicators: List[IndicatorResponse]
    attack_chain: Dict[str, Any]
    narrative_summary: str
