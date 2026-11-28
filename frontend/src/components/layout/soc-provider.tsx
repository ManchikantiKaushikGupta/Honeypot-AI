"use client";

import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { usePathname } from "next/navigation";
import { getAuthStatus, getHealth, invalidateApiCache } from "@/lib/api";
import type { AuthStatusResponse, HealthResponse } from "@/types/api";
import type { TimeRangeValue } from "@/lib/utils/format";

export type ConnectionState = "checking" | "online" | "degraded" | "offline";

interface SocContextValue {
  health: HealthResponse | null;
  connectionState: ConnectionState;
  healthError: string | null;
  lastCheckedAt: string | null;
  authStatus: AuthStatusResponse | null;
  timeRange: TimeRangeValue;
  setTimeRange: (range: TimeRangeValue) => void;
  refreshToken: number;
  triggerRefresh: () => void;
  refreshHealth: () => Promise<void>;
  settingsOpen: boolean;
  setSettingsOpen: (open: boolean) => void;
  theme: "dark" | "light";
  toggleTheme: () => void;
}

const SocContext = createContext<SocContextValue | null>(null);

function isSameHealth(a: HealthResponse | null, b: HealthResponse): boolean {
  if (!a) return false;
  return (
    a.status === b.status &&
    a.llm_connected === b.llm_connected &&
    a.llm_model === b.llm_model &&
    a.active_sessions === b.active_sessions &&
    a.long_term_memory_records === b.long_term_memory_records
  );
}

export function SocProvider({ children }: { children: React.ReactNode }) {
  const pathname = usePathname() || "/";
  const isLandingPage = pathname === "/";

  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [connectionState, setConnectionState] =
    useState<ConnectionState>("checking");
  const [healthError, setHealthError] = useState<string | null>(null);
  const [authStatus, setAuthStatus] = useState<AuthStatusResponse | null>(null);
  const [timeRange, setTimeRange] = useState<TimeRangeValue>("all");
  const [refreshToken, setRefreshToken] = useState(0);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [theme, setTheme] = useState<"dark" | "light">("dark");

  const authFetchedRef = useRef(false);
  const healthInFlightRef = useRef(false);

  // Initialize theme from localStorage (dark-first default)
  useEffect(() => {
    try {
      const saved = window.localStorage.getItem("honeypot-soc-theme");
      if (saved === "light" || saved === "dark") {
        setTheme(saved);
        document.documentElement.classList.toggle("dark", saved === "dark");
      } else {
        document.documentElement.classList.add("dark");
      }
    } catch {
      document.documentElement.classList.add("dark");
    }
  }, []);

  const toggleTheme = useCallback(() => {
    setTheme((prev) => {
      const next = prev === "dark" ? "light" : "dark";
      document.documentElement.classList.toggle("dark", next === "dark");
      try {
        window.localStorage.setItem("honeypot-soc-theme", next);
      } catch {
        // ignore storage restrictions
      }
      return next;
    });
  }, []);

  const refreshHealth = useCallback(async () => {
    if (healthInFlightRef.current) return;
    healthInFlightRef.current = true;
    try {
      const data = await getHealth();
      // Only trigger context re-renders when observable health values actually changed
      setHealth((prev) => (isSameHealth(prev, data) ? prev : data));
      setHealthError((prev) => (prev === null ? prev : null));
      const nextState: ConnectionState =
        data.status === "healthy" && data.llm_connected ? "online" : "degraded";
      setConnectionState((prev) => (prev === nextState ? prev : nextState));
    } catch (err) {
      setHealth((prev) => (prev === null ? prev : null));
      setConnectionState((prev) => (prev === "offline" ? prev : "offline"));
      const msg = err instanceof Error ? err.message : "Backend API unreachable";
      setHealthError((prev) => (prev === msg ? prev : msg));
    } finally {
      healthInFlightRef.current = false;
    }
  }, []);

  useEffect(() => {
    // Skip health & auth polling entirely on the public landing page
    if (isLandingPage) return;

    const controller = new AbortController();
    refreshHealth();

    if (!authFetchedRef.current) {
      authFetchedRef.current = true;
      getAuthStatus(controller.signal)
        .then(setAuthStatus)
        .catch(() => {
          authFetchedRef.current = false;
          setAuthStatus({ adminKeyConfigured: false, proxyMode: true });
        });
    }

    const interval = setInterval(() => {
      if (typeof document !== "undefined" && document.visibilityState === "hidden") {
        return;
      }
      refreshHealth();
    }, 15_000);

    const onVisibilityChange = () => {
      if (document.visibilityState === "visible") {
        refreshHealth();
      }
    };
    document.addEventListener("visibilitychange", onVisibilityChange);

    return () => {
      controller.abort();
      clearInterval(interval);
      document.removeEventListener("visibilitychange", onVisibilityChange);
    };
  }, [refreshHealth, isLandingPage]);

  const triggerRefresh = useCallback(() => {
    invalidateApiCache();
    refreshHealth();
    setRefreshToken((n) => n + 1);
  }, [refreshHealth]);

  const value = useMemo<SocContextValue>(
    () => ({
      health,
      connectionState,
      healthError,
      lastCheckedAt: health?.timestamp ?? null,
      authStatus,
      timeRange,
      setTimeRange,
      refreshToken,
      triggerRefresh,
      refreshHealth,
      settingsOpen,
      setSettingsOpen,
      theme,
      toggleTheme,
    }),
    [
      health,
      connectionState,
      healthError,
      authStatus,
      timeRange,
      refreshToken,
      triggerRefresh,
      refreshHealth,
      settingsOpen,
      theme,
      toggleTheme,
    ]
  );

  return <SocContext.Provider value={value}>{children}</SocContext.Provider>;
}

export function useSoc(): SocContextValue {
  const ctx = useContext(SocContext);
  if (!ctx) {
    throw new Error("useSoc must be used within a SocProvider");
  }
  return ctx;
}
