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
    classification_method: Optional[str] = "rule-based"


class CommandRequest(BaseModel):
    command: str = Field(..., description="The shell command submitted by the user or attacker")
    session_id: Optional[str] = Field(None, description="Unique session identifier for the terminal connection")


class LLMModelSelectionRequest(BaseModel):
    model: str = Field(..., description="LM Studio model key to load and use for shell responses")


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


class MethodDistributionItem(BaseModel):
    method: str
    count: int


class IndicatorResponse(BaseModel):
    type: str
    value: str
    context: str
    command: str
    confidence: float
    hash_type: Optional[str] = None
    is_inferred: bool = False
    validation_status: str = "unvalidated"
    source_attribution: str = "command_observation"
    scope: Optional[str] = None
    session_id: Optional[str] = None
    timestamp: Optional[str] = None
    evidence: List[str] = Field(default_factory=list)


class CTIReportResponse(BaseModel):
    schema_version: str = "3.0"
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
    progression: Optional[Dict[str, Any]] = None
    session_info: Optional[Dict[str, Any]] = None
    attacker_behavior: Optional[Dict[str, Any]] = None
    observed_attack_stages: List[Dict[str, Any]] = Field(default_factory=list)
    suspicious_command_sequences: List[Dict[str, Any]] = Field(default_factory=list)
    download_locations: List[Dict[str, Any]] = Field(default_factory=list)
    ioc_validation_summary: Optional[Dict[str, Any]] = None
    technique_evidence: List[Dict[str, Any]] = Field(default_factory=list)
    command_line_indicators: List[Dict[str, Any]] = Field(default_factory=list)


class AttackStageResponse(BaseModel):
    stage: str
    label: str
    mitre_tactic_id: str
    mitre_tactic_name: str
    is_inferred: bool
    confidence: float
    first_seen: str
    last_seen: str
    command_count: int
    evidence_commands: List[str] = Field(default_factory=list)
    techniques: List[str] = Field(default_factory=list)
    revisit_count: int = 0
    inferred_reason: Optional[str] = None


class SuspiciousCombinationResponse(BaseModel):
    pattern_name: str
    severity: str
    description: str
    matched_commands: List[str]
    mitre_tactics: List[str]
    confidence: float


class BehaviouralShiftResponse(BaseModel):
    from_stage: str
    to_stage: str
    timestamp: str
    description: str
    velocity: str
    time_delta_seconds: float


class BehaviouralAssessmentResponse(BaseModel):
    primary_intent: str
    sophistication_level: str
    current_posture: str
    progression_level: str
    overall_confidence: float
    is_meaningful_attack_sequence: bool
    summary: str


class AttackProgressionResponse(BaseModel):
    session_id: str
    first_observed_at: str
    last_observed_at: str
    duration_seconds: float
    total_commands: int
    current_stage: str
    stages: List[AttackStageResponse]
    stage_sequence: List[str]
    skipped_stages: List[str]
    revisited_stages: List[str]
    suspicious_combinations: List[SuspiciousCombinationResponse]
    behavioural_shifts: List[BehaviouralShiftResponse]
    assessment: BehaviouralAssessmentResponse
    explainability: Dict[str, Any]
    progression_level: str
    confidence: float
    is_meaningful_attack_sequence: bool

