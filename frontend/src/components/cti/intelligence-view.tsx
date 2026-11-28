"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { useSearchParams } from "next/navigation";
import {
  Brain,
  Check,
  Code2,
  Copy,
  Download,
  ExternalLink,
  Loader2,
  ShieldAlert,
  Target,
} from "lucide-react";
import {
  IconSwap,
  ShimmerText,
  SuccessCheck,
} from "@/components/ui/transitions";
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
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import {
  EvidenceOriginBadge,
  SeverityBadge,
} from "@/components/dashboard/severity-badge";
import {
  EmptyState,
  ErrorBanner,
  SectionHeader,
  TableSkeleton,
} from "@/components/dashboard/state-panels";
import { AttackStagePipeline } from "@/components/cti/attack-stage-pipeline";
import { IocTable } from "@/components/cti/ioc-table";
import {
  ApiError,
  curateSessionCTI,
  getCachedValue,
  getClassificationCategories,
  getSessionCTI,
  listCTIIndicators,
  listCTITechniques,
  listSessions,
} from "@/lib/api";
import type {
  CategoryInfo,
  CTIReportResponse,
  IndicatorResponse,
  MitreTechniqueCatalogItem,
  SessionInfo,
} from "@/types/api";
import { useSoc } from "@/components/layout/soc-provider";
import {
  formatConfidence,
  getTimeRangeCutoff,
} from "@/lib/utils/format";
import { cn } from "@/lib/utils";

const IOC_TYPES = [
  "all",
  "ip",
  "domain",
  "url",
  "hash",
  "filename",
  "file_path",
  "tool",
];

const VALIDATION_STATUSES = [
  "all",
  "valid_public",
  "valid_private",
  "valid_reserved",
  "valid_loopback",
  "valid_link_local",
  "valid_syntax",
  "unvalidated",
  "invalid",
];

export function IntelligenceView() {
  const searchParams = useSearchParams();
  const querySession = searchParams.get("session");
  const { refreshToken, timeRange, refreshHealth } = useSoc();

  const cachedSessions = getCachedValue<SessionInfo[]>("sessions:list");
  const cachedCategories = getCachedValue<CategoryInfo[]>("static:categories");
  const cachedTechniques = getCachedValue<MitreTechniqueCatalogItem[]>(
    "static:cti:techniques"
  );

  const [sessions, setSessions] = useState<SessionInfo[]>(
    () => cachedSessions ?? []
  );
  const [selectedSessionId, setSelectedSessionId] = useState<string>(() => {
    if (querySession) return querySession;
    const withCmds = cachedSessions?.find((s) => s.command_count > 0);
    return withCmds?.session_id || cachedSessions?.[0]?.session_id || "";
  });
  const [report, setReport] = useState<CTIReportResponse | null>(() =>
    selectedSessionId
      ? getCachedValue<CTIReportResponse>(`cti:session:${selectedSessionId}`) ??
      null
      : null
  );
  const [categories, setCategories] = useState<CategoryInfo[]>(
    () => cachedCategories ?? []
  );
  const [techniqueCatalog, setTechniqueCatalog] = useState<
    MitreTechniqueCatalogItem[]
  >(() => cachedTechniques ?? []);

  // Global IOC explorer filters
  const [iocType, setIocType] = useState("all");
  const [iocCategory, setIocCategory] = useState("all");
  const [iocTechnique, setIocTechnique] = useState("all");
  const [iocSessionFilter, setIocSessionFilter] = useState("all");
  const [iocValidation, setIocValidation] = useState("all");
  const [globalIndicators, setGlobalIndicators] = useState<IndicatorResponse[]>(
    []
  );
  const [loadingIndicators, setLoadingIndicators] = useState(false);

  const [loading, setLoading] = useState(() => !cachedSessions);
  const [loadingReport, setLoadingReport] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [showRawJson, setShowRawJson] = useState(false);
  const [copiedReport, setCopiedReport] = useState(false);
  const [curating, setCurating] = useState(false);
  const [curateNotice, setCurateNotice] = useState<{
    type: "success" | "error";
    text: string;
  } | null>(null);

  const loadBase = useCallback(
    async (signal?: AbortSignal) => {
      setError(null);
      try {
        const [sessList, catList, techList] = await Promise.all([
          listSessions(signal),
          getClassificationCategories(signal),
          listCTITechniques(signal),
        ]);
        setSessions(sessList);
        setCategories(catList);
        setTechniqueCatalog(techList);

        setSelectedSessionId((current) => {
          if (
            querySession &&
            sessList.some((s) => s.session_id === querySession)
          ) {
            return querySession;
          }
          if (current && sessList.some((s) => s.session_id === current)) {
            return current;
          }
          const withCmds = sessList.find((s) => s.command_count > 0);
          return withCmds?.session_id || sessList[0]?.session_id || "";
        });
      } catch (err) {
        if (signal?.aborted) return;
        setError(
          err instanceof ApiError
            ? err.detail
            : "Failed to load CTI data from FastAPI backend."
        );
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [querySession]
  );

  useEffect(() => {
    const controller = new AbortController();
    loadBase(controller.signal);
    return () => controller.abort();
  }, [loadBase, refreshToken]);

  // Fetch selected session CTI report
  useEffect(() => {
    if (!selectedSessionId) {
      setReport(null);
      return;
    }
    const controller = new AbortController();
    const cached = getCachedValue<CTIReportResponse>(
      `cti:session:${selectedSessionId}`
    );
    if (cached && refreshToken === 0) {
      setReport(cached);
      setLoadingReport(false);
    } else {
      setLoadingReport(true);
    }
    setCurateNotice(null);
    getSessionCTI(selectedSessionId, controller.signal)
      .then((res) => {
        if (!controller.signal.aborted) setReport(res);
      })
      .catch((err) => {
        if (controller.signal.aborted) return;
        setError(
          err instanceof ApiError
            ? err.detail
            : "Could not generate CTI report for the selected session."
        );
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoadingReport(false);
      });

    return () => controller.abort();
  }, [selectedSessionId, refreshToken]);

  // Fetch filtered global IOCs from GET /cti/indicators
  const fetchIndicators = useCallback(
    async (signal?: AbortSignal) => {
      setLoadingIndicators(true);
      try {
        const cutoff = getTimeRangeCutoff(timeRange);
        const list = await listCTIIndicators(
          {
            limit: 200,
            ioc_type: iocType !== "all" ? iocType : undefined,
            attack_category: iocCategory !== "all" ? iocCategory : undefined,
            technique_id: iocTechnique !== "all" ? iocTechnique : undefined,
            session_id: iocSessionFilter !== "all" ? iocSessionFilter : undefined,
            validation_status:
              iocValidation !== "all" ? iocValidation : undefined,
            start_time: cutoff ? cutoff.toISOString() : undefined,
          },
          signal
        );
        setGlobalIndicators(list);
      } catch {
        if (!signal?.aborted) setGlobalIndicators([]);
      } finally {
        if (!signal?.aborted) setLoadingIndicators(false);
      }
    },
    [
      iocType,
      iocCategory,
      iocTechnique,
      iocSessionFilter,
      iocValidation,
      timeRange,
    ]
  );

  useEffect(() => {
    const controller = new AbortController();
    fetchIndicators(controller.signal);
    return () => controller.abort();
  }, [fetchIndicators, refreshToken]);

  const handleCopyReport = async () => {
    if (!report) return;
    try {
      await navigator.clipboard.writeText(JSON.stringify(report, null, 2));
      setCopiedReport(true);
      setTimeout(() => setCopiedReport(false), 1800);
    } catch {
      // clipboard unavailable
    }
  };

  const handleDownloadJson = () => {
    if (!report) return;
    const blob = new Blob([JSON.stringify(report, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `honeypot-cti-${report.session_id}.json`;
    link.click();
    URL.revokeObjectURL(url);
  };

  const handleCurate = async () => {
    if (!selectedSessionId) return;
    setCurating(true);
    setCurateNotice(null);
    try {
      const res = await curateSessionCTI(selectedSessionId);
      setReport(res);
      setCurateNotice({
        type: "success",
        text: res.knowledge_curated
          ? "Session intelligence validated and persisted into ChromaDB long-term memory."
          : "CTI artifacts persisted in SQLite. Session did not meet minimum validated evidence threshold for ChromaDB vector embedding.",
      });
      refreshHealth();
    } catch (err) {
      setCurateNotice({
        type: "error",
        text:
          err instanceof ApiError
            ? err.detail
            : "Failed to curate session intelligence.",
      });
    } finally {
      setCurating(false);
    }
  };

  const threatBarColor = useMemo(() => {
    const lvl = (report?.threat_level || "LOW").toUpperCase();
    if (lvl === "CRITICAL") return "bg-red-500";
    if (lvl === "HIGH") return "bg-amber-500";
    if (lvl === "MEDIUM") return "bg-sky-400";
    return "bg-emerald-500";
  }, [report?.threat_level]);

  return (
    <div className="space-y-5">
      <SectionHeader
        title="Threat Intelligence (CTI)"
        description="Evidence-backed session threat reports, MITRE ATT&CK technique provenance, kill-chain reconstruction, and filterable IOC explorer."
        actions={
          sessions.length > 0 && (
            <Select
              value={selectedSessionId}
              onValueChange={(v) => {
                if (v) setSelectedSessionId(v);
              }}
            >
              <SelectTrigger className="h-9 w-64 font-mono text-xs" size="sm">
                <SelectValue placeholder="Select session for CTI" />
              </SelectTrigger>
              <SelectContent align="end">
                {sessions.map((s) => (
                  <SelectItem key={s.session_id} value={s.session_id}>
                    {s.session_id} ({s.command_count} cmds · {s.user})
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          )
        }
      />

      {error && (
        <ErrorBanner
          title="CTI Retrieval Error"
          message={error}
          onRetry={() => loadBase()}
        />
      )}

      {/* Session CTI Report */}
      {loading || loadingReport ? (
        <Card>
          <CardContent className="p-5">
            <TableSkeleton rows={5} />
          </CardContent>
        </Card>
      ) : !report ? (
        <EmptyState
          icon={<ShieldAlert className="size-5" />}
          title="No session available for CTI analysis"
          description="Execute attacker commands in Live Monitoring to generate structured Cyber Threat Intelligence reports."
        />
      ) : (
        <div className="space-y-5">
          {/* CTI Summary Card */}
          <Card>
            <CardHeader className="flex flex-col gap-4 border-b border-white/[0.05] pb-4 lg:flex-row lg:items-start lg:justify-between">
              <div className="space-y-2">
                <div className="flex flex-wrap items-center gap-2">
                  <CardTitle className="font-mono text-base font-semibold">
                    CTI Report · {report.session_id}
                  </CardTitle>
                  <SeverityBadge level={report.threat_level} />
                  <Badge variant="outline" className="font-mono text-[11px]">
                    Schema v{report.schema_version}
                  </Badge>
                </div>
                <CardDescription className="text-xs">
                  Attack Progression:{" "}
                  <span className="font-medium text-foreground">
                    {report.attack_progression}
                  </span>
                </CardDescription>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <Button
                  size="sm"
                  variant="outline"
                  disabled={curating || report.total_commands === 0}
                  onClick={handleCurate}
                >
                  {curating ? (
                    <>
                      <Loader2 className="mr-1.5 size-3.5 animate-spin" />
                      <ShimmerText text="Curating..." />
                    </>
                  ) : (
                    <>
                      <Brain className="mr-1.5 size-3.5 text-primary" />
                      Curate to Memory
                    </>
                  )}
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => setShowRawJson((v) => !v)}
                >
                  <Code2 className="mr-1.5 size-3.5" />
                  {showRawJson ? "Hide JSON" : "View JSON"}
                </Button>
                <Button size="sm" variant="outline" onClick={handleCopyReport}>
                  <IconSwap
                    state={copiedReport ? "b" : "a"}
                    iconA={<Copy className="size-3.5" />}
                    iconB={<Check className="size-3.5 text-emerald-400" />}
                    className="mr-1.5"
                  />
                  {copiedReport ? "Copied" : "Copy"}
                </Button>
                <Button size="sm" onClick={handleDownloadJson}>
                  <Download className="mr-1.5 size-3.5" />
                  Download JSON
                </Button>
              </div>
            </CardHeader>

            <CardContent className="space-y-4 pt-4">
              {curateNotice && (
                <div
                  className={cn(
                    "t-content-reveal flex items-center gap-2 rounded-xl border px-3.5 py-2.5 text-xs",
                    curateNotice.type === "success"
                      ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
                      : "border-red-500/35 bg-red-500/10 text-red-300"
                  )}
                >
                  {curateNotice.type === "success" ? (
                    <SuccessCheck
                      triggerKey={curateNotice.text}
                      className="shrink-0 text-emerald-400"
                    />
                  ) : (
                    <ShieldAlert className="size-4 shrink-0" />
                  )}
                  <span>{curateNotice.text}</span>
                </div>
              )}

              {/* Metrics Grid */}
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
                <div className="rounded-xl glass-tile p-3.5">
                  <div className="flex items-center justify-between text-xs text-muted-foreground">
                    <span>Threat Score</span>
                    <span className="font-mono font-semibold text-foreground">
                      {report.threat_score.toFixed(1)} / 10.0
                    </span>
                  </div>
                  <div className="mt-2.5 h-2 w-full overflow-hidden rounded-full bg-muted">
                    <div
                      key={report.session_id}
                      className={cn(
                        "t-bar-meter-fill h-full rounded-full",
                        threatBarColor
                      )}
                      style={{
                        width: `${Math.min(100, Math.max(0, report.threat_score * 10))}%`,
                      }}
                    />
                  </div>
                </div>

                <div className="rounded-xl glass-tile p-3.5">
                  <p className="text-xs text-muted-foreground">Total Commands</p>
                  <p className="mt-1 font-mono text-xl font-semibold tabular-nums text-foreground">
                    {report.total_commands}
                  </p>
                </div>

                <div className="rounded-xl glass-tile p-3.5">
                  <p className="text-xs text-muted-foreground">
                    Observed MITRE Tactics
                  </p>
                  <p className="mt-1 font-mono text-xl font-semibold tabular-nums text-foreground">
                    {report.tactics_observed.length}
                  </p>
                  {report.tactics_observed.length > 0 && (
                    <p className="mt-0.5 truncate font-mono text-[10px] text-muted-foreground">
                      {report.tactics_observed.join(", ")}
                    </p>
                  )}
                </div>

                <div className="rounded-xl glass-tile p-3.5">
                  <p className="text-xs text-muted-foreground">
                    Observed vs Inferred IOCs
                  </p>
                  <div className="mt-1.5 flex items-center gap-2 font-mono text-xs">
                    <Badge
                      variant="outline"
                      className="border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                    >
                      {report.ioc_validation_summary?.directly_observed ??
                        report.indicators.filter((i) => !i.is_inferred).length}{" "}
                      Observed
                    </Badge>
                    <Badge
                      variant="outline"
                      className="border-amber-500/40 bg-amber-500/10 text-amber-300"
                    >
                      {report.ioc_validation_summary?.inferred ??
                        report.indicators.filter((i) => i.is_inferred).length}{" "}
                      Inferred
                    </Badge>
                  </div>
                </div>
              </div>

              {/* Narrative Summary */}
              <div className="rounded-xl border border-primary/25 bg-primary/8 p-4 text-xs leading-relaxed">
                <p className="mb-1 font-semibold uppercase tracking-wider text-primary text-[11px]">
                  Analyst Narrative Summary
                </p>
                <p className="text-foreground/90">{report.narrative_summary}</p>
              </div>

              {showRawJson && (
                <pre className="max-h-96 overflow-auto rounded-xl border border-border bg-[#0d0d0d] p-4 font-mono text-[11px] text-neutral-300">
                  {JSON.stringify(report, null, 2)}
                </pre>
              )}
            </CardContent>
          </Card>

          {/* MITRE ATT&CK Intelligence */}
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-sm font-semibold">
                <Target className="size-4 text-primary" />
                MITRE ATT&CK Intelligence ({report.techniques.length})
              </CardTitle>
              <CardDescription className="text-xs">
                Direct pattern matches are labeled Observed; category-fallback
                mappings are explicitly labeled Inferred.
              </CardDescription>
            </CardHeader>
            <CardContent>
              {report.techniques.length === 0 ? (
                <EmptyState
                  icon={<Target className="size-5" />}
                  title="No MITRE techniques recognized in this session"
                  description="No commands in this session matched the deterministic MITRE rule catalog or category inference."
                />
              ) : (
                <div className="overflow-x-auto">
                  <Table>
                    <TableHeader>
                      <TableRow className="border-border/70 hover:bg-transparent">
                        <TableHead className="text-xs">Technique</TableHead>
                        <TableHead className="text-xs">Tactic</TableHead>
                        <TableHead className="text-xs">Basis</TableHead>
                        <TableHead className="text-xs">Confidence</TableHead>
                        <TableHead className="text-xs">Evidence</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {report.techniques.map((t) => (
                        <TableRow
                          key={t.technique_id}
                          className="border-border/60"
                        >
                          <TableCell className="text-xs">
                            <div className="flex items-center gap-2">
                              <Badge
                                variant="outline"
                                className="border-primary/40 bg-primary/10 font-mono text-primary"
                              >
                                {t.technique_id}
                              </Badge>
                              <span className="font-medium text-foreground">
                                {t.technique_name}
                              </span>
                              {t.reference_url && (
                                <a
                                  href={t.reference_url}
                                  target="_blank"
                                  rel="noreferrer"
                                  className="text-muted-foreground hover:text-primary"
                                  aria-label={`Open MITRE page for ${t.technique_id}`}
                                >
                                  <ExternalLink className="size-3" />
                                </a>
                              )}
                            </div>
                          </TableCell>
                          <TableCell className="text-xs text-muted-foreground">
                            {t.tactic_name} ({t.tactic_id})
                          </TableCell>
                          <TableCell>
                            <EvidenceOriginBadge
                              isInferred={t.mapping_source !== "pattern_match"}
                            />
                          </TableCell>
                          <TableCell className="font-mono text-xs tabular-nums">
                            {formatConfidence(t.confidence)}
                          </TableCell>
                          <TableCell className="max-w-[320px]">
                            <div className="flex flex-wrap gap-1">
                              {(t.supporting_evidence || t.evidence_commands || [])
                                .slice(0, 3)
                                .map((cmd, i) => (
                                  <code
                                    key={i}
                                    className="max-w-[200px] truncate rounded bg-muted px-1.5 py-0.5 font-mono text-[10px]"
                                  >
                                    {cmd}
                                  </code>
                                ))}
                            </div>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>
              )}
            </CardContent>
          </Card>

          {/* Attack Chain Visualization */}
          {report.progression && report.progression.total_commands > 0 && (
            <Card>
              <CardHeader>
                <CardTitle className="text-sm font-semibold">
                  Attack Chain & Behavioral Shifts
                </CardTitle>
                <CardDescription className="text-xs">
                  Observed and inferred kill-chain stages, suspicious multi-step
                  sequences, and behavioral transitions.
                </CardDescription>
              </CardHeader>
              <CardContent>
                <AttackStagePipeline progression={report.progression} />
              </CardContent>
            </Card>
          )}
        </div>
      )}

      {/* Filterable Global IOC Explorer */}
      <Card>
        <CardHeader className="space-y-3">
          <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <CardTitle className="text-sm font-semibold">
                Indicators of Compromise (IOC) Explorer
              </CardTitle>
              <CardDescription className="text-xs">
                Filter observed indicators across all sessions via{" "}
                <code className="font-mono text-[11px]">
                  GET /cti/indicators
                </code>
                .
              </CardDescription>
            </div>
            <Badge variant="secondary" className="w-fit font-mono text-xs">
              {globalIndicators.length} indicators
            </Badge>
          </div>

          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-5">
            <Select
              value={iocType}
              onValueChange={(v) => v && setIocType(v)}
            >
              <SelectTrigger className="h-8 w-full text-xs" size="sm">
                <SelectValue placeholder="IOC Type">
                  {iocType === "all" ? "All IOC Types" : iocType.toUpperCase()}
                </SelectValue>
              </SelectTrigger>
              <SelectContent>
                {IOC_TYPES.map((t) => (
                  <SelectItem key={t} value={t}>
                    {t === "all" ? "All IOC Types" : t.toUpperCase()}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>

            <Select
              value={iocCategory}
              onValueChange={(v) => v && setIocCategory(v)}
            >
              <SelectTrigger className="h-8 w-full text-xs" size="sm">
                <SelectValue placeholder="Attack Category">
                  {iocCategory === "all"
                    ? "All Categories"
                    : categories.find((c) => c.key === iocCategory)?.label ??
                    iocCategory}
                </SelectValue>
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All Categories</SelectItem>
                {categories.map((c) => (
                  <SelectItem key={c.key} value={c.key}>
                    {c.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>

            <Select
              value={iocTechnique}
              onValueChange={(v) => v && setIocTechnique(v)}
            >
              <SelectTrigger className="h-8 w-full text-xs" size="sm">
                <SelectValue placeholder="MITRE Technique">
                  {iocTechnique === "all"
                    ? "All Techniques"
                    : iocTechnique}
                </SelectValue>
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All Techniques</SelectItem>
                {techniqueCatalog.map((t) => (
                  <SelectItem key={t.technique_id} value={t.technique_id}>
                    {t.technique_id} · {t.technique_name}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>

            <Select
              value={iocSessionFilter}
              onValueChange={(v) => v && setIocSessionFilter(v)}
            >
              <SelectTrigger className="h-8 w-full text-xs" size="sm">
                <SelectValue placeholder="Session">
                  {iocSessionFilter === "all"
                    ? "All Sessions"
                    : iocSessionFilter}
                </SelectValue>
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All Sessions</SelectItem>
                {sessions.map((s) => (
                  <SelectItem key={s.session_id} value={s.session_id}>
                    {s.session_id}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>

            <Select
              value={iocValidation}
              onValueChange={(v) => v && setIocValidation(v)}
            >
              <SelectTrigger className="h-8 w-full text-xs" size="sm">
                <SelectValue placeholder="Validation">
                  {iocValidation === "all"
                    ? "All Validations"
                    : iocValidation.replace(/_/g, " ")}
                </SelectValue>
              </SelectTrigger>
              <SelectContent>
                {VALIDATION_STATUSES.map((st) => (
                  <SelectItem key={st} value={st}>
                    {st === "all"
                      ? "All Validations"
                      : st.replace(/_/g, " ")}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
        </CardHeader>
        <CardContent>
          {loadingIndicators ? (
            <TableSkeleton rows={4} />
          ) : (
            <IocTable indicators={globalIndicators} showSessionColumn />
          )}
        </CardContent>
      </Card>
    </div>
  );
}
