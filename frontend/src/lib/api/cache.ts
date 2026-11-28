/**
 * Lightweight client-side SWR cache & in-flight GET request deduplicator.
 * - Deduplicates concurrent identical requests across components
 * - Serves warm snapshots immediately on tab switch (0ms skeleton flash)
 * - Invalidates cleanly on mutations and manual refresh
 */

interface CacheEntry<T> {
  data: T;
  storedAt: number;
}

const responseCache = new Map<string, CacheEntry<unknown>>();
const inFlightRequests = new Map<string, Promise<unknown>>();
let cacheGeneration = 0;

function createAbortError(): Error {
  const err = new Error("Request aborted");
  err.name = "AbortError";
  return err;
}

export function getCachedValue<T>(key: string, maxAgeMs?: number): T | undefined {
  const entry = responseCache.get(key);
  if (!entry) return undefined;
  if (maxAgeMs !== undefined && Date.now() - entry.storedAt > maxAgeMs) {
    return undefined;
  }
  return entry.data as T;
}

export function setCachedValue<T>(key: string, data: T): void {
  responseCache.set(key, { data, storedAt: Date.now() });
}

export function invalidateApiCache(prefix?: string): void {
  cacheGeneration += 1;
  if (!prefix) {
    responseCache.clear();
    return;
  }
  for (const key of responseCache.keys()) {
    if (key.startsWith(prefix)) {
      responseCache.delete(key);
    }
  }
}

function withCallerAbort<T>(promise: Promise<T>, signal?: AbortSignal): Promise<T> {
  if (!signal) return promise;
  if (signal.aborted) {
    return Promise.reject(createAbortError());
  }

  return new Promise<T>((resolve, reject) => {
    const onAbort = () => {
      reject(createAbortError());
    };

    signal.addEventListener("abort", onAbort, { once: true });

    promise.then(
      (value) => {
        signal.removeEventListener("abort", onAbort);
        resolve(value);
      },
      (err) => {
        signal.removeEventListener("abort", onAbort);
        reject(err);
      }
    );
  });
}

export function fetchWithDedup<T>(
  key: string,
  fetcher: () => Promise<T>,
  options: { ttlMs?: number; forceRefresh?: boolean; signal?: AbortSignal } = {}
): Promise<T> {
  const { ttlMs = 0, forceRefresh = false, signal } = options;

  if (signal?.aborted) {
    return Promise.reject(createAbortError());
  }

  if (!forceRefresh && ttlMs > 0) {
    const cached = getCachedValue<T>(key, ttlMs);
    if (cached !== undefined) {
      return Promise.resolve(cached);
    }
  }

  const existing = inFlightRequests.get(key) as Promise<T> | undefined;
  if (existing && !forceRefresh) {
    return withCallerAbort(existing, signal);
  }

  const startGeneration = cacheGeneration;
  const promise = fetcher()
    .then((result) => {
      if (cacheGeneration === startGeneration) {
        setCachedValue(key, result);
      }
      return result;
    })
    .finally(() => {
      if (inFlightRequests.get(key) === promise) {
        inFlightRequests.delete(key);
      }
    });

  inFlightRequests.set(key, promise);
  return withCallerAbort(promise, signal);
}
