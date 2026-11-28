import { invalidateApiCache } from "./cache";

const READ_ONLY_POST_ENDPOINTS = new Set([
  "/classification/classify",
  "/memory/retrieve",
]);

export class ApiError extends Error {
  status: number;
  detail: string;
  unreachable: boolean;

  constructor(status: number, detail: string, unreachable = false) {
    super(detail);
    this.name = "ApiError";
    this.status = status;
    this.detail = detail;
    this.unreachable = unreachable;
  }
}

export function getApiBaseUrl(): string {
  const envUrl = process.env.NEXT_PUBLIC_API_BASE_URL;
  if (envUrl && envUrl.trim().length > 0) {
    return envUrl.trim().replace(/\/+$/, "");
  }
  return "/api/proxy";
}

interface RequestOptions {
  method?: "GET" | "POST";
  body?: unknown;
  timeoutMs?: number;
  signal?: AbortSignal;
}

export async function apiRequest<T>(
  endpoint: string,
  options: RequestOptions = {}
): Promise<T> {
  const { method = "GET", body, timeoutMs = 15_000, signal } = options;
  const normalizedEndpoint = endpoint.startsWith("/") ? endpoint : `/${endpoint}`;
  const url = `${getApiBaseUrl()}${normalizedEndpoint}`;

  const controller = new AbortController();
  let timedOut = false;
  const timeout = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);

  const onExternalAbort = () => controller.abort();
  if (signal) {
    if (signal.aborted) {
      clearTimeout(timeout);
      throw new ApiError(0, "Request aborted", false);
    }
    signal.addEventListener("abort", onExternalAbort, { once: true });
  }

  try {
    const response = await fetch(url, {
      method,
      headers: {
        Accept: "application/json",
        ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
      signal: controller.signal,
      cache: "no-store",
    });

    const text = await response.text();
    let parsed: unknown = null;
    if (text) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = { detail: text };
      }
    }

    if (!response.ok) {
      const payload = (parsed ?? {}) as { detail?: string; unreachable?: boolean };
      const detail =
        typeof payload.detail === "string" && payload.detail.length > 0
          ? payload.detail
          : `Request failed with status ${response.status}`;
      const unreachable = Boolean(payload.unreachable) || response.status === 503;
      throw new ApiError(response.status, detail, unreachable);
    }

    if (method === "POST" && !READ_ONLY_POST_ENDPOINTS.has(normalizedEndpoint)) {
      invalidateApiCache();
    }

    return parsed as T;
  } catch (error) {
    if (error instanceof ApiError) {
      throw error;
    }
    if (error instanceof Error && error.name === "AbortError") {
      if (signal?.aborted && !timedOut) {
        throw new ApiError(0, "Request aborted", false);
      }
      throw new ApiError(504, "Request timed out while waiting for the backend.", false);
    }
    throw new ApiError(
      503,
      "Unable to reach the honeypot backend API.",
      true
    );
  } finally {
    clearTimeout(timeout);
    if (signal) {
      signal.removeEventListener("abort", onExternalAbort);
    }
  }
}

export function buildQueryString(params: Record<string, string | number | undefined | null>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== null && value !== "") {
      search.set(key, String(value));
    }
  }
  const qs = search.toString();
  return qs ? `?${qs}` : "";
}
