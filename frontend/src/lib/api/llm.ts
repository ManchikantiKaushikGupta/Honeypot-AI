import { apiRequest } from "./client";
import type {
  AuthStatusResponse,
  HealthResponse,
  LLMModelSelectionResponse,
  LLMModelsResponse,
} from "@/types/api";

export function getHealth(signal?: AbortSignal): Promise<HealthResponse> {
  return apiRequest<HealthResponse>("/health", { signal, timeoutMs: 8_000 });
}

export function listLLMModels(
  signal?: AbortSignal
): Promise<LLMModelsResponse> {
  return apiRequest<LLMModelsResponse>("/llm/models", {
    signal,
    timeoutMs: 10_000,
  });
}

export function selectLLMModel(
  model: string
): Promise<LLMModelSelectionResponse> {
  return apiRequest<LLMModelSelectionResponse>("/llm/model", {
    method: "POST",
    body: { model },
    timeoutMs: 185_000,
  });
}

export async function getAuthStatus(
  signal?: AbortSignal
): Promise<AuthStatusResponse> {
  const res = await fetch("/api/auth-status", { signal, cache: "no-store" });
  if (!res.ok) {
    return { adminKeyConfigured: false, proxyMode: true };
  }
  return res.json();
}
