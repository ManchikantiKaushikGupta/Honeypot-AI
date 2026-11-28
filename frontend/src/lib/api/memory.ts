import { fetchWithDedup } from "./cache";
import { apiRequest, buildQueryString } from "./client";
import type {
  KnowledgeItemRequest,
  KnowledgeItemResponse,
  RetrieveRequest,
  RetrieveResponse,
} from "@/types/api";

export function listKnowledge(
  limit = 50,
  signal?: AbortSignal,
  forceRefresh = false
): Promise<KnowledgeItemResponse[]> {
  return fetchWithDedup(
    `memory:knowledge:${limit}`,
    () =>
      apiRequest<KnowledgeItemResponse[]>(
        `/memory/knowledge${buildQueryString({ limit })}`,
        { timeoutMs: 45_000 }
      ),
    { ttlMs: 2000, forceRefresh, signal }
  );
}

export function addKnowledge(
  item: KnowledgeItemRequest
): Promise<KnowledgeItemResponse> {
  return apiRequest<KnowledgeItemResponse>("/memory/knowledge", {
    method: "POST",
    body: item,
    timeoutMs: 90_000,
  });
}

export function retrieveKnowledge(
  req: RetrieveRequest
): Promise<RetrieveResponse> {
  return apiRequest<RetrieveResponse>("/memory/retrieve", {
    method: "POST",
    body: req,
    timeoutMs: 90_000,
  });
}
