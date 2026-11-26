import { apiRequest, buildQueryString } from "./client";
import type {
  AttackProgressionResponse,
  ProgressionSummary,
  SessionCommandRecord,
  SessionInfo,
} from "@/types/api";

export function listSessions(signal?: AbortSignal): Promise<SessionInfo[]> {
  return apiRequest<SessionInfo[]>("/sessions", { signal });
}

export function getSessionCommands(
  sessionId: string,
  signal?: AbortSignal
): Promise<SessionCommandRecord[]> {
  return apiRequest<SessionCommandRecord[]>(
    `/sessions/${encodeURIComponent(sessionId)}/commands`,
    { signal }
  );
}

export function resetSession(
  sessionId: string
): Promise<{ status: string; session_id: string }> {
  return apiRequest(`/sessions/${encodeURIComponent(sessionId)}/reset`, {
    method: "POST",
    body: {},
  });
}

export function completeSession(
  sessionId: string
): Promise<{
  status: string;
  session_id: string;
  knowledge_records: number;
  knowledge_curated: boolean;
}> {
  return apiRequest(`/sessions/${encodeURIComponent(sessionId)}/complete`, {
    method: "POST",
    body: {},
    timeoutMs: 90_000,
  });
}

export function getSessionProgression(
  sessionId: string,
  signal?: AbortSignal
): Promise<AttackProgressionResponse> {
  return apiRequest<AttackProgressionResponse>(
    `/sessions/${encodeURIComponent(sessionId)}/progression`,
    { signal }
  );
}

export function analyzeSessionProgression(
  sessionId: string
): Promise<AttackProgressionResponse> {
  return apiRequest<AttackProgressionResponse>(
    `/sessions/${encodeURIComponent(sessionId)}/progression/analyze`,
    { method: "POST", body: {} }
  );
}

export function listProgressions(
  limit = 50,
  signal?: AbortSignal
): Promise<ProgressionSummary[]> {
  return apiRequest<ProgressionSummary[]>(
    `/progressions${buildQueryString({ limit })}`,
    { signal }
  );
}
