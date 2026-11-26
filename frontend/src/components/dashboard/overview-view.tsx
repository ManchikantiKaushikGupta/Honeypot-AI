"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import {
  Activity,
  Cpu,
  Database,
  Server,
  ShieldAlert,
  Terminal,
  Users,
} from "lucide-react";
import { LearnMoreChevron } from "@/components/ui/transitions";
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
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { KpiCard } from "@/components/dashboard/kpi-card";
import {
  CategoryBadge,
  SeverityBadge,
} from "@/components/dashboard/severity-badge";
import {
  ChartCardSkeleton,
  EmptyState,
  ErrorBanner,
  KpiGridSkeleton,
  TableSkeleton,
} from "@/components/dashboard/state-panels";
import {
  AttackActivityChart,
  type CommandTimePoint,
} from "@/components/charts/attack-activity-chart";
import { CategoryDistributionChart } from "@/components/charts/category-distribution-chart";
import { useSoc } from "@/components/layout/soc-provider";
import {
  ApiError,
  getClassificationCategories,
  getClassificationDistribution,
  getSessionCommands,
  listSessions,
} from "@/lib/api";
import type {
  CategoryDistributionItem,
  CategoryInfo,
  SessionCommandRecord,
  SessionInfo,
} from "@/types/api";
import {
  formatRelativeTime,
  formatTimestamp,
  inferCategorySeverity,
  isWithinTimeRange,
} from "@/lib/utils/format";
import { cn } from "@/lib/utils";

interface RecentActivityRow {
  sessionId: string;
  actor: string;
  cwd: string;
  latestCommand: string;
  category: string | null;
  categoryLabel: string | null;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  isInjection: boolean;
  timestamp: string;
  commandCount: number;
}

export function OverviewView() {
  const { health, connectionState, timeRange, refreshToken, setSettingsOpen } =
    useSoc();

  const [sessions, setSessions] = useState<SessionInfo[]>([]);
  const [distribution, setDistribution] = useState<CategoryDistributionItem[]>(
    []
  );
  const [categories, setCategories] = useState<CategoryInfo[]>([]);
  const [sessionCommandsMap, setSessionCommandsMap] = useState<
    Record<string, SessionCommandRecord[]>
  >({});
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const fetchOverview = useCallback(async (signal?: AbortSignal) => {
    setError(null);
    try {
      const [sessRes, distRes, catRes] = await Promise.all([
        listSessions(signal),
        getClassificationDistribution(signal),
        getClassificationCategories(signal),
      ]);

      setSessions(sessRes);
      setDistribution(distRes);
      setCategories(catRes);

      const targetSessions = sessRes
        .filter((s) => s.command_count > 0)
        .slice(0, 20);

      if (targetSessions.length > 0) {
        const cmdResults = await Promise.allSettled(
          targetSessions.map((s) =>
            getSessionCommands(s.session_id, signal).then((cmds) => ({
              sessionId: s.session_id,
              cmds,
            }))
          )
        );

        const map: Record<string, SessionCommandRecord[]> = {};
        for (const r of cmdResults) {
          if (r.status === "fulfilled") {
            map[r.value.sessionId] = r.value.cmds;
          }
        }
        setSessionCommandsMap(map);
      } else {
        setSessionCommandsMap({});
      }
    } catch (err) {
      if (signal?.aborted) return;
      if (err instanceof ApiError) {
        setError(err.detail);
      } else {
        setError("Failed to load overview telemetry from FastAPI backend.");
      }
    } finally {
      if (!signal?.aborted) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    fetchOverview(controller.signal);
    return () => controller.abort();
  }, [fetchOverview, refreshToken]);

  const backendUnavailable = connectionState === "offline" || Boolean(error);

  const allCommandPoints = useMemo<CommandTimePoint[]>(() => {
    const pts: CommandTimePoint[] = [];
    for (const cmds of Object.values(sessionCommandsMap)) {
      for (const c of cmds) {
        pts.push({
          timestamp: c.timestamp,
          attack_category: c.attack_category,
          is_injection: c.is_injection,
        });
      }
    }
    return pts;
  }, [sessionCommandsMap]);

  const totalCommandsAnalyzed = useMemo(
    () => sessions.reduce((sum, s) => sum + (s.command_count || 0), 0),
    [sessions]
  );

  const criticalThreatsCount = useMemo(() => {
    const criticalKeys = new Set([
      "privilege_escalation",
      "exfiltration",
      "prompt_injection",
    ]);
    return distribution.reduce(
      (sum, item) =>
        criticalKeys.has(item.category.toLowerCase()) ? sum + item.count : sum,
      0
    );
  }, [distribution]);

  const recentActivity = useMemo<RecentActivityRow[]>(() => {
    const rows: RecentActivityRow[] = [];
    for (const s of sessions) {
      const cmds = sessionCommandsMap[s.session_id] || [];
      const latest = cmds.length > 0 ? cmds[cmds.length - 1] : null;
      const ts = latest?.timestamp || s.created_at;
      if (!isWithinTimeRange(ts, timeRange)) continue;

      const hasCriticalInSession = cmds.some(
        (c) =>
          c.is_injection ||
          inferCategorySeverity(c.attack_category, c.is_injection) === "CRITICAL"
      );
      const latestSeverity = latest
        ? inferCategorySeverity(latest.attack_category, latest.is_injection)
        : "LOW";

      rows.push({
        sessionId: s.session_id,
        actor: `${s.user}@${s.hostname}`,
        cwd: s.cwd,
        latestCommand: latest?.command ?? "(no commands recorded)",
        category: latest?.attack_category ?? null,
        categoryLabel: latest?.attack_label ?? null,
        severity: hasCriticalInSession ? "CRITICAL" : latestSeverity,
        isInjection: Boolean(latest?.is_injection),
        timestamp: ts,
        commandCount: s.command_count,
      });
    }

    return rows
      .sort((a, b) => (b.timestamp || "").localeCompare(a.timestamp || ""))
      .slice(0, 10);
  }, [sessions, sessionCommandsMap, timeRange]);

  const healthCards = useMemo(() => {
    const backendStatus =
      connectionState === "offline"
        ? { label: "Offline", tone: "red" as const }
        : connectionState === "checking"
          ? { label: "Checking", tone: "neutral" as const }
          : { label: "Online", tone: "green" as const };

    const llmStatus = !health
      ? {
        label: connectionState === "checking" ? "Checking" : "Offline",
        tone:
          connectionState === "checking"
            ? ("neutral" as const)
            : ("red" as const),
      }
      : health.llm_connected
        ? { label: "Online", tone: "green" as const }
        : { label: "Degraded (Fallback)", tone: "amber" as const };

    return { backendStatus, llmStatus };
  }, [connectionState, health]);

  return (
    <div className="space-y-4">
      {error && (
        <ErrorBanner
          title="Unable to fetch telemetry from FastAPI backend"
          message={error}
          onRetry={() => fetchOverview()}
        />
      )}

      {/* A. Primary KPI Cards */}
      {loading && sessions.length === 0 ? (
        <KpiGridSkeleton count={4} />
      ) : (
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <KpiCard
            title="Total Attacker Sessions"
            value={sessions.length}
            description="Persisted interactive sessions recorded in SQLite"
            icon={Users}
            accent="cyan"
            unavailable={backendUnavailable}
          />
          <KpiCard
            title="Active Sessions"
            value={health?.active_sessions}
            description="Currently held in honeypot session manager memory"
            icon={Activity}
            accent="green"
            unavailable={!health || connectionState === "offline"}
          />
          <KpiCard
            title="Total Commands Analyzed"
            value={totalCommandsAnalyzed}
            description="Shell commands inspected by security & classifier pipeline"
            icon={Terminal}
            accent="default"
            unavailable={backendUnavailable}
          />
          <KpiCard
            title="Critical Threats"
            value={criticalThreatsCount}
            description="Privilege escalation, exfiltration, and prompt injection hits"
            icon={ShieldAlert}
            accent={criticalThreatsCount > 0 ? "red" : "amber"}
            unavailable={backendUnavailable}
          />
        </div>
      )}

      {/* B & C. Attack Activity Time-Series + Classification Distribution */}
      {loading && sessions.length === 0 ? (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
          <ChartCardSkeleton className="lg:col-span-8" />
          <ChartCardSkeleton className="lg:col-span-4" />
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
          <AttackActivityChart
            events={allCommandPoints}
            timeRange={timeRange}
            className="lg:col-span-8"
          />
          <CategoryDistributionChart
            distribution={distribution}
            categories={categories}
            className="lg:col-span-4"
          />
        </div>
      )}

      {/* E. System Health Observability Strip */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5">
        <HealthMiniCard
          icon={Server}
          label="FastAPI Backend"
          value={healthCards.backendStatus.label}
          tone={healthCards.backendStatus.tone}
        />
        <HealthMiniCard
          icon={Cpu}
          label="LM Studio"
          value={healthCards.llmStatus.label}
          tone={healthCards.llmStatus.tone}
          onClick={() => setSettingsOpen(true)}
        />
        <HealthMiniCard
          icon={Terminal}
          label="Active LLM Model"
          value={health?.llm_model || "Unavailable"}
          tone={health ? "neutral" : "red"}
          mono
          onClick={() => setSettingsOpen(true)}
        />
        <HealthMiniCard
          icon={Activity}
          label="Active Sessions"
          value={health ? String(health.active_sessions) : "—"}
          tone={health ? "cyan" : "red"}
          mono
        />
        <HealthMiniCard
          icon={Database}
          label="ChromaDB Records"
          value={
            health ? `${health.long_term_memory_records.toLocaleString()}` : "—"
          }
          tone={health ? "cyan" : "red"}
          mono
        />
      </div>

      {/* D. Recent Attacker Activity Table */}
      <Card>
        <CardHeader className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
          <div className="space-y-1">
            <CardTitle className="text-sm font-medium text-foreground">
              Recent attacker activity
            </CardTitle>
            <CardDescription className="text-xs text-muted-foreground">
              Latest observed sessions and commands. Source IP addresses are
              omitted because the session schema does not capture client IPs.
            </CardDescription>
          </div>
          <Button
            size="sm"
            variant="ghost"
            className="t-learn h-7 bg-white/[0.04] ring-1 ring-white/[0.06] text-xs hover:bg-white/[0.08]"
            render={<Link href="/sessions" />}
          >
            View All Sessions
            <LearnMoreChevron className="ml-1" />
          </Button>
        </CardHeader>
        <CardContent>
          {loading && sessions.length === 0 ? (
            <TableSkeleton rows={5} />
          ) : recentActivity.length === 0 ? (
            <EmptyState
              icon={<Terminal className="size-5" />}
              title="No attacker sessions recorded"
              description="Open Live Monitoring to run commands against the simulated Ubuntu shell or connect via the SSH honeypot."
              action={
                <Button size="sm" render={<Link href="/monitoring" />}>
                  Open Interactive Terminal
                </Button>
              }
            />
          ) : (
            <div className="overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow className="border-white/[0.06] hover:bg-transparent">
                    <TableHead className="text-xs font-normal text-muted-foreground">
                      Session ID
                    </TableHead>
                    <TableHead className="text-xs font-normal text-muted-foreground">
                      Simulated Context
                    </TableHead>
                    <TableHead className="text-xs font-normal text-muted-foreground">
                      Latest Command
                    </TableHead>
                    <TableHead className="text-xs font-normal text-muted-foreground">
                      Attack Category
                    </TableHead>
                    <TableHead className="text-xs font-normal text-muted-foreground">
                      Severity
                    </TableHead>
                    <TableHead className="text-xs font-normal text-muted-foreground">
                      Timestamp
                    </TableHead>
                    <TableHead className="text-right text-xs font-normal text-muted-foreground">
                      Action
                    </TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {recentActivity.map((row) => (
                    <TableRow
                      key={row.sessionId}
                      className="border-white/[0.04] transition-colors hover:bg-white/[0.03]"
                    >
                      <TableCell className="font-mono text-xs font-medium text-foreground">
                        <Link
                          href={`/sessions?session=${encodeURIComponent(
                            row.sessionId
                          )}`}
                          className="hover:underline"
                        >
                          {row.sessionId}
                        </Link>
                      </TableCell>
                      <TableCell className="font-mono text-xs text-muted-foreground">
                        <span>{row.actor}</span>
                        <span className="ml-1.5 rounded bg-white/[0.06] px-1.5 py-0.5 text-[10px]">
                          {row.commandCount} cmd
                          {row.commandCount === 1 ? "" : "s"}
                        </span>
                      </TableCell>
                      <TableCell className="max-w-[280px]">
                        <code className="block truncate rounded bg-white/[0.04] px-2 py-0.5 font-mono text-[11px] text-foreground">
                          {row.latestCommand}
                        </code>
                      </TableCell>
                      <TableCell>
                        <CategoryBadge
                          category={row.category}
                          label={row.categoryLabel}
                        />
                      </TableCell>
                      <TableCell>
                        <div className="flex items-center gap-1.5">
                          <SeverityBadge level={row.severity} />
                          {row.isInjection && (
                            <Badge
                              variant="outline"
                              className="border-red-500/40 bg-red-500/15 text-[10px] text-red-300"
                            >
                              INJ
                            </Badge>
                          )}
                        </div>
                      </TableCell>
                      <TableCell className="whitespace-nowrap font-mono text-[11px] text-muted-foreground">
                        <div>{formatTimestamp(row.timestamp)}</div>
                        <div className="text-[10px] opacity-70">
                          {formatRelativeTime(row.timestamp)}
                        </div>
                      </TableCell>
                      <TableCell className="text-right">
                        <Button
                          size="sm"
                          variant="ghost"
                          className="t-learn h-7 px-2 text-xs text-muted-foreground hover:text-foreground"
                          render={
                            <Link
                              href={`/sessions?session=${encodeURIComponent(
                                row.sessionId
                              )}`}
                            />
                          }
                        >
                          Inspect
                          <LearnMoreChevron className="ml-1" />
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

function HealthMiniCard({
  icon: Icon,
  label,
  value,
  tone,
  mono = false,
  onClick,
}: {
  icon: typeof Server;
  label: string;
  value: string;
  tone: "green" | "amber" | "red" | "cyan" | "neutral";
  mono?: boolean;
  onClick?: () => void;
}) {
  const dotClass =
    tone === "green"
      ? "bg-emerald-500"
      : tone === "amber"
        ? "bg-amber-500"
        : tone === "red"
          ? "bg-red-500"
          : tone === "cyan"
            ? "bg-neutral-300"
            : "bg-neutral-400";

  const Wrapper = onClick ? "button" : "div";

  return (
    <Wrapper
      type={onClick ? "button" : undefined}
      onClick={onClick}
      className={cn(
        "flex items-center justify-between gap-3 rounded-2xl glass-surface px-4 py-3 text-left transition-colors",
        onClick && "cursor-pointer hover:bg-white/[0.06]"
      )}
    >
      <div className="min-w-0 space-y-1">
        <p className="text-[11px] text-muted-foreground">{label}</p>
        <div className="flex items-center gap-1.5">
          <span className={cn("size-1.5 shrink-0 rounded-full", dotClass)} />
          <span
            className={cn(
              "truncate text-xs font-medium text-foreground",
              mono && "font-mono tabular-nums"
            )}
            title={value}
          >
            {value}
          </span>
        </div>
      </div>
      <Icon className="size-3.5 shrink-0 text-muted-foreground/50" />
    </Wrapper>
  );
}
