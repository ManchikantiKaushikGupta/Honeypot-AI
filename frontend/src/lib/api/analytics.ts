import { fetchWithDedup } from "./cache";
import { apiRequest, buildQueryString } from "./client";
import type {
  AnalyticsSummaryResponse,
  CategoryDistributionItem,
  CategoryInfo,
  ClassificationResult,
  DashboardOverviewResponse,
  DeceptionEvent,
  MethodDistributionItem,
  MonitoringSnapshotResponse,
} from "@/types/api";

const STATIC_TTL_MS = 5 * 60_000;

export function getDashboardOverview(
  signal?: AbortSignal,
  forceRefresh = false
): Promise<DashboardOverviewResponse> {
  return fetchWithDedup(
    "dashboard:overview",
    () => apiRequest<DashboardOverviewResponse>("/dashboard/overview"),
    { ttlMs: 1500, forceRefresh, signal }
  );
}

export function getMonitoringSnapshot(
  limit = 60,
  signal?: AbortSignal
): Promise<MonitoringSnapshotResponse> {
  return fetchWithDedup(
    `monitoring:snapshot:${limit}`,
    () =>
      apiRequest<MonitoringSnapshotResponse>(
        `/monitoring/snapshot${buildQueryString({ limit })}`
      ),
    { forceRefresh: true, signal }
  );
}

export function getAnalyticsSummary(
  signal?: AbortSignal,
  forceRefresh = false
): Promise<AnalyticsSummaryResponse> {
  return fetchWithDedup(
    "analytics:summary",
    () => apiRequest<AnalyticsSummaryResponse>("/analytics/summary"),
    { ttlMs: 2000, forceRefresh, signal }
  );
}

export function getClassificationCategories(
  signal?: AbortSignal
): Promise<CategoryInfo[]> {
  return fetchWithDedup(
    "static:categories",
    () => apiRequest<CategoryInfo[]>("/classification/categories"),
    { ttlMs: STATIC_TTL_MS, signal }
  );
}

export function getClassificationDistribution(
  signal?: AbortSignal
): Promise<CategoryDistributionItem[]> {
  return apiRequest<CategoryDistributionItem[]>("/classification/distribution", {
    signal,
  });
}

export function getClassificationMethods(
  signal?: AbortSignal
): Promise<MethodDistributionItem[]> {
  return apiRequest<MethodDistributionItem[]>("/classification/methods", {
    signal,
  });
}

export function classifyCommand(command: string): Promise<ClassificationResult> {
  return apiRequest<ClassificationResult>("/classification/classify", {
    method: "POST",
    body: { command },
  });
}

export function getDeceptionAnalytics(
  signal?: AbortSignal
): Promise<DeceptionEvent[]> {
  return apiRequest<DeceptionEvent[]>("/deception/analytics", { signal });
}
