"use client";

import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
} from "react";
import { getAuthStatus, getHealth } from "@/lib/api";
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

export function SocProvider({ children }: { children: React.ReactNode }) {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [connectionState, setConnectionState] =
    useState<ConnectionState>("checking");
  const [healthError, setHealthError] = useState<string | null>(null);
  const [lastCheckedAt, setLastCheckedAt] = useState<string | null>(null);
  const [authStatus, setAuthStatus] = useState<AuthStatusResponse | null>(null);
  const [timeRange, setTimeRange] = useState<TimeRangeValue>("all");
  const [refreshToken, setRefreshToken] = useState(0);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [theme, setTheme] = useState<"dark" | "light">("dark");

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
    try {
      const data = await getHealth();
      setHealth(data);
      setHealthError(null);
      setLastCheckedAt(new Date().toISOString());
      if (data.status === "healthy" && data.llm_connected) {
        setConnectionState("online");
      } else if (data.status === "healthy") {
        setConnectionState("degraded");
      } else {
        setConnectionState("degraded");
      }
    } catch (err) {
      setHealth(null);
      setConnectionState("offline");
      setHealthError(
        err instanceof Error ? err.message : "Backend API unreachable"
      );
      setLastCheckedAt(new Date().toISOString());
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    refreshHealth();
    getAuthStatus(controller.signal)
      .then(setAuthStatus)
      .catch(() => setAuthStatus({ adminKeyConfigured: false, proxyMode: true }));

    const interval = setInterval(() => {
      refreshHealth();
    }, 15_000);

    return () => {
      controller.abort();
      clearInterval(interval);
    };
  }, [refreshHealth]);

  const triggerRefresh = useCallback(() => {
    refreshHealth();
    setRefreshToken((n) => n + 1);
  }, [refreshHealth]);

  const value = useMemo<SocContextValue>(
    () => ({
      health,
      connectionState,
      healthError,
      lastCheckedAt,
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
      lastCheckedAt,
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
