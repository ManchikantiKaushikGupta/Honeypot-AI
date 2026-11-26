import { apiRequest, buildQueryString } from "./client";
import type {
  CTIReportResponse,
  IndicatorFilterParams,
  IndicatorResponse,
  MitreTechniqueCatalogItem,
} from "@/types/api";

export function getSessionCTI(
  sessionId: string,
  signal?: AbortSignal
): Promise<CTIReportResponse> {
  return apiRequest<CTIReportResponse>(
    `/cti/session/${encodeURIComponent(sessionId)}`,
    { signal }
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
  return apiRequest<MitreTechniqueCatalogItem[]>("/cti/techniques", { signal });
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
