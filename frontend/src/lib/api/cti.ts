import { fetchWithDedup } from "./cache";
import { apiRequest, buildQueryString } from "./client";
import type {
  CTIReportResponse,
  IndicatorFilterParams,
  IndicatorResponse,
  MitreTechniqueCatalogItem,
} from "@/types/api";

const STATIC_TTL_MS = 5 * 60_000;

export function getSessionCTI(
  sessionId: string,
  signal?: AbortSignal
): Promise<CTIReportResponse> {
  return fetchWithDedup(
    `cti:session:${sessionId}`,
    () =>
      apiRequest<CTIReportResponse>(
        `/cti/session/${encodeURIComponent(sessionId)}`
      ),
    { ttlMs: 2000, signal }
  );
}

export function curateSessionCTI(
  sessionId: string
): Promise<CTIReportResponse> {
  return apiRequest<CTIReportResponse>(
    `/cti/session/${encodeURIComponent(sessionId)}/curate`,
    { method: "POST", body: {}, timeoutMs: 90_000 }
  );
}

export function listCTITechniques(
  signal?: AbortSignal
): Promise<MitreTechniqueCatalogItem[]> {
  return fetchWithDedup(
    "static:cti:techniques",
    () => apiRequest<MitreTechniqueCatalogItem[]>("/cti/techniques"),
    { ttlMs: STATIC_TTL_MS, signal }
  );
}

export function listCTIIndicators(
  filters: IndicatorFilterParams = {},
  signal?: AbortSignal
): Promise<IndicatorResponse[]> {
  const qs = buildQueryString({
    limit: filters.limit,
    ioc_type: filters.ioc_type,
    attack_category: filters.attack_category,
    technique_id: filters.technique_id,
    session_id: filters.session_id,
    start_time: filters.start_time,
    end_time: filters.end_time,
    validation_status: filters.validation_status,
  });
  return apiRequest<IndicatorResponse[]>(`/cti/indicators${qs}`, { signal });
}
