"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import {
  Activity,
  Brain,
  Clock,
  Folder,
  Pause,
  Play,
  RefreshCw,
  ShieldAlert,
  Terminal,
  User,
} from "lucide-react";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import {
  CategoryBadge,
  HandlerBadge,
  MethodBadge,
  SeverityBadge,
} from "@/components/dashboard/severity-badge";
import {
  EmptyState,
  ErrorBanner,
  SectionHeader,
  TableSkeleton,
} from "@/components/dashboard/state-panels";
import { InteractiveTerminal } from "@/components/terminal/interactive-terminal";
import {
  IconSwap,
  LearnMoreChevron,
  ShimmerText,
} from "@/components/ui/transitions";
import {
  ApiError,
  getCachedValue,
  getMonitoringSnapshot,
} from "@/lib/api";
import type {
  MonitoringSnapshotResponse,
  SessionInfo,
  TerminalResponse,
} from "@/types/api";
import { useSoc } from "@/components/layout/soc-provider";
import {
  formatConfidence,
  formatRelativeTime,
  formatTimestamp,
  inferCategorySeverity,
} from "@/lib/utils/format";

interface LiveFeedEvent {
  key: string;
  sessionId: string;
  command: string;
  output: string;
  timestamp: string;
  category: string | null;
  categoryLabel: string | null;
  confidence: number | null;
  method: string | null;
  handledBy: string;
  isInjection: boolean;
  securityFlags: string[];
  hasRag: boolean;
}

const POLL_INTERVAL_MS = 5000;

function mapSnapshotEvents(
  snapshot: MonitoringSnapshotResponse | undefined
): LiveFeedEvent[] {
  if (!snapshot) return [];
  return snapshot.recent_commands.map((c) => ({
    key: `db-${c.session_id}-${c.id}`,
    sessionId: c.session_id,
    command: c.command,
    output: c.response,
    timestamp: c.timestamp,
    category: c.attack_category,
    categoryLabel: c.attack_label,
    confidence: c.classification_confidence,
    method: c.classification_method,
    handledBy: c.handled_by,
    isInjection: Boolean(c.is_injection),
    securityFlags: c.is_injection ? ["prompt_injection_detected"] : [],
    hasRag: false,
  }));
}

export function MonitoringView() {
  const { refreshToken } = useSoc();
  const initialSnapshot = getCachedValue<MonitoringSnapshotResponse>(
    "monitoring:snapshot:60"
  );
  const [sessions, setSessions] = useState<SessionInfo[]>(
    () => initialSnapshot?.sessions ?? []
  );
  const [polledEvents, setPolledEvents] = useState<LiveFeedEvent[]>(() =>
    mapSnapshotEvents(initialSnapshot)
  );
  const [liveTerminalEvents, setLiveTerminalEvents] = useState<LiveFeedEvent[]>(
    []
  );
  const [attachedSessionId, setAttachedSessionId] = useState<
    string | undefined
  >(undefined);
  const [pollingEnabled, setPollingEnabled] = useState(true);
  const [lastSyncedAt, setLastSyncedAt] = useState<string | null>(null);
  const [loading, setLoading] = useState(() => !initialSnapshot);
  const [error, setError] = useState<string | null>(null);

  const inFlightRef = useRef(false);

  const pollTelemetry = useCallback(async (signal?: AbortSignal) => {
    if (inFlightRef.current) return;
    inFlightRef.current = true;
    try {
      const snapshot = await getMonitoringSnapshot(60, signal);
      if (signal?.aborted) return;
      setSessions(snapshot.sessions);
      setPolledEvents(mapSnapshotEvents(snapshot));
      setError(null);
      setLastSyncedAt(new Date().toISOString());
    } catch (err) {
      if (signal?.aborted) return;
      setError(
        err instanceof ApiError
          ? err.detail
          : "Unable to poll monitoring data from FastAPI backend."
      );
    } finally {
      inFlightRef.current = false;
      if (!signal?.aborted) setLoading(false);
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    pollTelemetry(controller.signal);

    if (!pollingEnabled) {
      return () => controller.abort();
    }

    const timer = setInterval(() => {
      if (typeof document !== "undefined" && document.visibilityState === "hidden") {
        return;
      }
      pollTelemetry(controller.signal);
    }, POLL_INTERVAL_MS);

    const onVisibilityChange = () => {
      if (document.visibilityState === "visible") {
        pollTelemetry(controller.signal);
      }
    };
    document.addEventListener("visibilitychange", onVisibilityChange);

    return () => {
      controller.abort();
      clearInterval(timer);
      document.removeEventListener("visibilitychange", onVisibilityChange);
    };
  }, [pollTelemetry, pollingEnabled, refreshToken]);

  const handleTerminalExecuted = (resp: TerminalResponse) => {
    const ragCount = resp.security?.retrieved_knowledge?.length ?? 0;
    const liveEvent: LiveFeedEvent = {
      key: `live-${resp.session_id}-${resp.timestamp}-${resp.command}`,
      sessionId: resp.session_id,
      command: resp.command,
      output: resp.output,
      timestamp: resp.timestamp,
      category: resp.classification?.primary_category ?? null,
      categoryLabel: resp.classification?.primary_label ?? null,
      confidence: resp.classification?.confidence ?? null,
      method: resp.classification?.classification_method ?? null,
      handledBy: resp.handled_by,
      isInjection: Boolean(resp.security?.is_injection),
      securityFlags: resp.security?.flags ?? [],
      hasRag: ragCount > 0,
    };
    setLiveTerminalEvents((prev) => [liveEvent, ...prev].slice(0, 30));
    // Trigger an immediate refresh to update session counters
    pollTelemetry();
  };

  // Merge live terminal events (which include RAG & security flags) with polled SQLite events
  const mergedFeed = useMemo<LiveFeedEvent[]>(() => {
    const liveBySignature = new Map<string, LiveFeedEvent>();
    for (const ev of liveTerminalEvents) {
      const sig = `${ev.sessionId}|${ev.command}`;
      if (!liveBySignature.has(sig)) {
        liveBySignature.set(sig, ev);
      }
    }

    const seen = new Set<string>();
    const out: LiveFeedEvent[] = [];

    for (const ev of polledEvents) {
      const sig = `${ev.sessionId}|${ev.command}`;
      const enriched = liveBySignature.get(sig);
      const merged: LiveFeedEvent = enriched
        ? {
          ...ev,
          hasRag: enriched.hasRag,
          securityFlags:
            enriched.securityFlags.length > 0
              ? enriched.securityFlags
              : ev.securityFlags,
        }
        : ev;
      out.push(merged);
      seen.add(sig);
    }

    for (const ev of liveTerminalEvents) {
      const sig = `${ev.sessionId}|${ev.command}`;
      if (!seen.has(sig)) {
        out.unshift(ev);
      }
    }

    return out
      .sort((a, b) => (b.timestamp || "").localeCompare(a.timestamp || ""))
      .slice(0, 50);
  }, [polledEvents, liveTerminalEvents]);

  return (
    <div className="space-y-5">
      <SectionHeader
        title="Live Monitoring"
        description="Continuously polled attacker session telemetry (5s REST polling) and interactive simulated Linux shell."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Badge
              variant="outline"
              className="h-8 gap-1.5 rounded-lg border-border bg-card px-2.5 font-mono text-[11px] text-muted-foreground"
            >
              <Clock className="size-3 text-primary" />
              {pollingEnabled ? (
                <ShimmerText text="Polling: 5s" />
              ) : (
                "Polling Paused"
              )}
              {lastSyncedAt && (
                <span className="hidden sm:inline">
                  · Synced {formatTimestamp(lastSyncedAt)}
                </span>
              )}
            </Badge>
            <Button
              size="sm"
              variant="outline"
              onClick={() => setPollingEnabled((p) => !p)}
            >
              <IconSwap
                state={pollingEnabled ? "a" : "b"}
                iconA={<Pause className="size-3.5" />}
                iconB={<Play className="size-3.5" />}
                className="mr-1.5"
              />
              {pollingEnabled ? "Pause" : "Resume"}
            </Button>
            <Button
              size="sm"
              variant="outline"
              onClick={() => pollTelemetry()}
            >
              <RefreshCw className="mr-1.5 size-3.5" />
              Sync Now
            </Button>
          </div>
        }
      />

      {error && (
        <ErrorBanner
          title="Monitoring Poll Failed"
          message={error}
          onRetry={() => pollTelemetry()}
        />
      )}

      {/* Top Grid: Interactive Terminal + Active Sessions */}
      <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
        <div className="xl:col-span-7">
          <InteractiveTerminal
            initialSessionId={attachedSessionId}
            onCommandExecuted={handleTerminalExecuted}
          />
        </div>

        <Card className="xl:col-span-5">
          <CardHeader className="flex flex-row items-center justify-between border-b border-white/[0.05] pb-3">
            <div>
              <CardTitle className="flex items-center gap-2 text-sm font-medium">
                <Activity className="size-4 text-muted-foreground" />
                Active & Recorded Sessions
              </CardTitle>
              <CardDescription className="text-xs">
                Click a session to inspect full timeline or attach the terminal.
              </CardDescription>
            </div>
            <Badge variant="secondary" className="font-mono text-xs tabular-nums">
              {sessions.length}
            </Badge>
          </CardHeader>
          <CardContent className="max-h-[480px] overflow-y-auto pt-3">
            {loading && sessions.length === 0 ? (
              <TableSkeleton rows={5} />
            ) : sessions.length === 0 ? (
              <EmptyState
                icon={<Terminal className="size-5" />}
                title="No sessions active"
                description="Run a command in the interactive terminal to start your first simulated attacker session."
                className="py-10"
              />
            ) : (
              <div className="space-y-2.5">
                {sessions.map((s) => (
                  <div
                    key={s.session_id}
                    className="rounded-xl glass-tile p-3 transition-colors hover:bg-white/[0.05]"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span className="size-2 rounded-full bg-emerald-500" />
                        <Link
                          href={`/sessions?session=${encodeURIComponent(s.session_id)}`}
                          className="font-mono text-xs font-semibold text-primary hover:underline"
                        >
                          {s.session_id}
                        </Link>
                        <Badge
                          variant="outline"
                          className="font-mono text-[10px] tabular-nums"
                        >
                          {s.command_count} cmd{s.command_count === 1 ? "" : "s"}
                        </Badge>
                      </div>
                      <span className="font-mono text-[11px] text-muted-foreground">
                        {formatRelativeTime(s.created_at)}
                      </span>
                    </div>

                    <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11px] text-muted-foreground">
                      <span className="flex items-center gap-1">
                        <User className="size-3" />
                        {s.user}@{s.hostname}
                      </span>
                      <span className="flex items-center gap-1 truncate">
                        <Folder className="size-3 shrink-0" />
                        <span className="truncate">{s.cwd}</span>
                      </span>
                    </div>

                    <div className="mt-2.5 flex items-center justify-end gap-1.5">
                      <Button
                        size="sm"
                        variant="ghost"
                        className="h-7 px-2 text-xs"
                        onClick={() => setAttachedSessionId(s.session_id)}
                      >
                        <Terminal className="mr-1 size-3" />
                        Attach Shell
                      </Button>
                      <Button
                        size="sm"
                        variant="outline"
                        className="t-learn h-7 px-2 text-xs"
                        render={
                          <Link
                            href={`/sessions?session=${encodeURIComponent(
                              s.session_id
                            )}`}
                          />
                        }
                      >
                        Inspect
                        <LearnMoreChevron className="ml-1" />
                      </Button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      {/* Live Command Activity Feed */}
      <Card>
        <CardHeader className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <CardTitle className="text-sm font-medium">
              Live Terminal Command Feed
            </CardTitle>
            <CardDescription className="text-xs">
              Chronological stream of submitted commands, honeypot responses,
              classifications, handling mode, and security flags.
            </CardDescription>
          </div>
          <Badge variant="outline" className="w-fit font-mono text-xs">
            {mergedFeed.length} events shown
          </Badge>
        </CardHeader>
        <CardContent>
          {loading && mergedFeed.length === 0 ? (
            <TableSkeleton rows={6} />
          ) : mergedFeed.length === 0 ? (
            <EmptyState
              icon={<Activity className="size-5" />}
              title="No commands observed yet"
              description="Submit commands through the Interactive Terminal above or via the SSH honeypot to watch classified activity appear here."
            />
          ) : (
            <div className="space-y-2.5">
              {mergedFeed.map((ev) => {
                const severity = inferCategorySeverity(
                  ev.category,
                  ev.isInjection
                );
                const outputPreview =
                  ev.output.length > 220
                    ? `${ev.output.slice(0, 220)}…`
                    : ev.output;

                return (
                  <div
                    key={ev.key}
                    className="rounded-xl glass-tile p-3.5 transition-colors hover:bg-white/[0.045]"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <Link
                          href={`/sessions?session=${encodeURIComponent(ev.sessionId)}`}
                          className="rounded-md bg-primary/10 px-2 py-0.5 font-mono text-[11px] font-semibold text-primary hover:underline"
                        >
                          {ev.sessionId}
                        </Link>
                        <SeverityBadge level={severity} />
                        <CategoryBadge
                          category={ev.category}
                          label={ev.categoryLabel}
                        />
                        {ev.confidence !== null &&
                          ev.confidence !== undefined && (
                            <Badge
                              variant="outline"
                              className="font-mono text-[10px] text-sky-300"
                            >
                              {formatConfidence(ev.confidence)}
                            </Badge>
                          )}
                        <HandlerBadge handledBy={ev.handledBy} />
                        {ev.method && <MethodBadge method={ev.method} />}
                        {ev.hasRag && (
                          <Badge
                            variant="outline"
                            className="border-amber-500/40 bg-amber-500/15 text-[10px] text-amber-300"
                          >
                            <Brain className="mr-1 size-3" />
                            RAG Context
                          </Badge>
                        )}
                        {ev.isInjection && (
                          <Badge
                            variant="outline"
                            className="border-red-500/50 bg-red-500/20 text-[10px] font-semibold text-red-300"
                          >
                            <ShieldAlert className="mr-1 size-3" />
                            Prompt Injection
                          </Badge>
                        )}
                      </div>
                      <span className="font-mono text-[11px] text-muted-foreground">
                        {formatTimestamp(ev.timestamp)}
                      </span>
                    </div>

                    <div className="mt-2.5 rounded-lg border border-border/70 bg-[#0d0d0d] px-3 py-2 font-mono text-xs">
                      <div className="text-neutral-100">
                        <span className="mr-1.5 text-emerald-400">$</span>
                        {ev.command}
                      </div>
                      {outputPreview && (
                        <pre className="mt-1.5 whitespace-pre-wrap break-words text-[11px] text-neutral-400">
                          {outputPreview}
                        </pre>
                      )}
                    </div>

                    {ev.securityFlags.length > 0 && (
                      <div className="mt-2 flex flex-wrap items-center gap-1.5 text-[11px] text-amber-300">
                        <span>Flags:</span>
                        {ev.securityFlags.map((flag, idx) => (
                          <code
                            key={idx}
                            className="rounded bg-amber-500/15 px-1.5 py-0.5 font-mono text-[10px]"
                          >
                            {flag}
                          </code>
                        ))}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
