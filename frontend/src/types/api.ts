export interface SecurityCheckResult {
  is_valid: boolean;
  is_injection: boolean;
  confidence: number;
  flags: string[];
  retrieved_knowledge?: Array<Record<string, unknown>> | null;
}

export interface ClassificationResult {
  primary_category: string;
  primary_label: string;
  confidence: number;
  matched_evidence: string[];
  secondary_categories: string[];
  mitre_tactic_id: string;
  mitre_tactic_name: string;
  mitre_technique_ids: string[];
  is_uncertain: boolean;
  classification_method?: string;
}

export interface CommandRequest {
  command: string;
  session_id?: string | null;
}

export interface TerminalResponse {
  session_id: string;
  command: string;
  output: string;
  cwd: string;
  user: string;
  hostname: string;
  prompt: string;
  exit_code: number;
  handled_by: string;
  security?: SecurityCheckResult | null;
  classification?: ClassificationResult | null;
  timestamp: string;
}

export interface SessionInfo {
  session_id: string;
  created_at: string;
  user: string;
  hostname: string;
  cwd: string;
  command_count: number;
}

export interface SessionCommandRecord {
  id: number;
  command: string;
  response: string;
  cwd: string;
  exit_code: number;
  handled_by: string;
  is_injection: boolean;
  timestamp: string;
  attack_category: string | null;
  attack_label: string | null;
  classification_confidence: number | null;
  classification_method: string;
  mitre_tactic_id: string | null;
  mitre_technique_ids: string;
  is_uncertain: boolean | null;
}

export interface HealthResponse {
  status: string;
  timestamp: string;
  llm_connected: boolean;
  llm_model: string;
  active_sessions: number;
  long_term_memory_records: number;
}

export interface LLMModelChoice {
  id: string;
  label: string;
  loaded_instances: Array<{ id?: string; [key: string]: unknown }>;
}

export interface LLMModelsResponse {
  models: LLMModelChoice[];
  active_model: string;
}

export interface LLMModelSelectionResponse {
  active_model: string;
  label: string;
}

export interface KnowledgeItemRequest {
  id: string;
  document: string;
  metadata?: Record<string, unknown>;
}

export interface KnowledgeItemResponse {
  id: string;
  document: string;
  metadata: Record<string, unknown>;
}

export interface RetrieveRequest {
  query: string;
  top_k?: number;
  score_threshold?: number | null;
}

export interface RetrieveMatch {
  id: string;
  document: string;
  metadata: Record<string, unknown>;
  distance: number;
  similarity_score: number;
}

export interface RetrieveResponse {
  query: string;
  matches: RetrieveMatch[];
  formatted_context: string;
}

export interface CategoryInfo {
  key: string;
  label: string;
  mitre_tactic_id: string;
  mitre_tactic_name: string;
  mitre_technique_ids: string[];
}

export interface CategoryDistributionItem {
  category: string;
  count: number;
}

export interface MethodDistributionItem {
  method: string;
  count: number;
}

export interface DeceptionEvent {
  session_id: string;
  strategy: string;
  trigger_command: string;
  decoy_path: string;
  interaction_command: string | null;
  subsequent_commands: string[];
  interacted: boolean;
  decoy_response_seconds: number;
}

export interface IndicatorResponse {
  type: string;
  value: string;
  context: string;
  command: string;
  confidence: number;
  hash_type?: string | null;
  is_inferred: boolean;
  validation_status: string;
  source_attribution: string;
  scope?: string | null;
  session_id?: string | null;
  timestamp?: string | null;
  evidence: string[];
}

export interface IndicatorFilterParams {
  limit?: number;
  ioc_type?: string;
  attack_category?: string;
  technique_id?: string;
  session_id?: string;
  start_time?: string;
  end_time?: string;
  validation_status?: string;
}

export interface MitreTechniqueCatalogItem {
  technique_id: string;
  technique_name: string;
  reference_url: string;
}

export interface MitreTechniqueEvidence {
  tactic_id: string;
  tactic_name: string;
  category: string;
  evidence_commands: string[];
  confidence: number;
  technique_id: string;
  technique_name: string;
  reference_url?: string;
  context_evidence?: string[];
  mapping_source: string;
  supporting_evidence?: string[];
}

export interface AttackChainStage {
  stage_index: number;
  category: string;
  label: string;
  mitre_tactic_id: string;
  commands: string[];
  start_time: string;
  end_time: string;
  command_count: number;
}

export interface AttackChainSummary {
  session_id?: string;
  total_commands?: number;
  stages?: AttackChainStage[];
  unique_tactics?: string[];
  progression_level?: string;
  transitions?: string[];
}

export interface AttackStageResponse {
  stage: string;
  label: string;
  mitre_tactic_id: string;
  mitre_tactic_name: string;
  is_inferred: boolean;
  confidence: number;
  first_seen: string;
  last_seen: string;
  command_count: number;
  evidence_commands: string[];
  techniques: string[];
  revisit_count: number;
  inferred_reason?: string | null;
}

export interface SuspiciousCombinationResponse {
  pattern_name: string;
  severity: string;
  description: string;
  matched_commands: string[];
  mitre_tactics: string[];
  confidence: number;
}

export interface BehaviouralShiftResponse {
  from_stage: string;
  to_stage: string;
  timestamp: string;
  description: string;
  velocity: string;
  time_delta_seconds: number;
}

export interface BehaviouralAssessmentResponse {
  primary_intent: string;
  sophistication_level: string;
  current_posture: string;
  progression_level: string;
  overall_confidence: number;
  is_meaningful_attack_sequence: boolean;
  summary: string;
}

export interface AttackProgressionResponse {
  session_id: string;
  first_observed_at: string;
  last_observed_at: string;
  duration_seconds: number;
  total_commands: number;
  current_stage: string;
  stages: AttackStageResponse[];
  stage_sequence: string[];
  skipped_stages: string[];
  revisited_stages: string[];
  suspicious_combinations: SuspiciousCombinationResponse[];
  behavioural_shifts: BehaviouralShiftResponse[];
  assessment: BehaviouralAssessmentResponse;
  explainability: Record<string, unknown>;
  progression_level: string;
  confidence: number;
  is_meaningful_attack_sequence: boolean;
}

export interface ProgressionSummary {
  session_id: string;
  current_stage: string;
  progression_level: string;
  total_commands: number;
  confidence: number;
  is_meaningful_attack_sequence: boolean;
  updated_at: string;
}

export interface CTIReportResponse {
  schema_version: string;
  session_id: string;
  threat_level: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL" | string;
  threat_score: number;
  total_commands: number;
  attack_progression: string;
  tactics_observed: string[];
  techniques: MitreTechniqueEvidence[];
  indicators: IndicatorResponse[];
  attack_chain: AttackChainSummary;
  narrative_summary: string;
  progression?: AttackProgressionResponse | null;
  session_info?: Record<string, unknown> | null;
  attacker_behavior?: {
    attack_progression?: string;
    tactics_observed?: string[];
    categories_observed?: string[];
    stage_transitions?: string[];
  } | null;
  observed_attack_stages: AttackChainStage[];
  suspicious_command_sequences: Array<{
    stage_index?: number;
    category?: string;
    commands?: string[];
    confidence?: number;
    is_inferred?: boolean;
  }>;
  download_locations: IndicatorResponse[];
  ioc_validation_summary?: {
    total: number;
    directly_observed: number;
    inferred: number;
    by_status: Record<string, number>;
    maliciousness_assessed: boolean;
  } | null;
  technique_evidence: MitreTechniqueEvidence[];
  command_line_indicators: Array<{
    command: string;
    attack_category: string;
    confidence: number;
    timestamp: string;
    is_inferred: boolean;
    supporting_evidence: string[];
  }>;
  knowledge_curated?: boolean;
}

export interface AuthStatusResponse {
  adminKeyConfigured: boolean;
  proxyMode: boolean;
}

export interface ActivityEventPoint {
  timestamp: string;
  attack_category: string | null;
  is_injection: boolean;
}

export interface DashboardRecentSession {
  session_id: string;
  created_at: string;
  user: string;
  hostname: string;
  cwd: string;
  command_count: number;
  latest_command: string | null;
  latest_category: string | null;
  latest_category_label: string | null;
  latest_is_injection: boolean;
  latest_timestamp: string;
  has_critical: boolean;
}

export interface DashboardOverviewResponse {
  total_sessions: number;
  total_commands: number;
  critical_threats: number;
  distribution: CategoryDistributionItem[];
  categories: CategoryInfo[];
  activity_events: ActivityEventPoint[];
  recent_sessions: DashboardRecentSession[];
}

export interface MonitoringCommandRecord {
  id: number;
  session_id: string;
  command: string;
  response: string;
  cwd: string;
  exit_code: number;
  handled_by: string;
  is_injection: boolean;
  timestamp: string;
  attack_category: string | null;
  attack_label: string | null;
  classification_confidence: number | null;
  classification_method: string;
}

export interface MonitoringSnapshotResponse {
  sessions: SessionInfo[];
  recent_commands: MonitoringCommandRecord[];
}

export interface ObservedMitreTechnique extends MitreTechniqueEvidence {
  sessionCount: number;
}

export interface AnalyticsSummaryResponse {
  categories: CategoryInfo[];
  distribution: CategoryDistributionItem[];
  methods: MethodDistributionItem[];
  techniques_catalog: MitreTechniqueCatalogItem[];
  progressions: ProgressionSummary[];
  deception_events: DeceptionEvent[];
  sessions: SessionInfo[];
  observed_techniques: ObservedMitreTechnique[];
  initial_progression_session: string;
  initial_progression: AttackProgressionResponse | null;
}
