"use client";

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import {
  Activity,
  Brain,
  ExternalLink,
  Folder,
  Loader2,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  Terminal,
  User,
} from "lucide-react";
import {
  ShimmerText,
  SlidingTabs,
  SuccessCheck,
  TransitionAccordion,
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
  CategoryBadge,
  EvidenceOriginBadge,
  HandlerBadge,
  MethodBadge,
  SeverityBadge,
} from "@/components/dashboard/severity-badge";
import {
  EmptyState,
  ErrorBanner,
  TableSkeleton,
} from "@/components/dashboard/state-panels";
import { ConfirmDialog } from "@/components/dashboard/confirm-dialog";
import { AttackStagePipeline } from "@/components/cti/attack-stage-pipeline";
import { InteractiveTerminal } from "@/components/terminal/interactive-terminal";
import {
  analyzeSessionProgression,
  ApiError,
  completeSession,
  getSessionCommands,
  getSessionCTI,
  getSessionProgression,
  resetSession,
} from "@/lib/api";
import type {
  AttackProgressionResponse,
  CTIReportResponse,
  SessionCommandRecord,
  SessionInfo,
} from "@/types/api";
import {
  formatConfidence,
  formatDuration,
  formatTimestamp,
} from "@/lib/utils/format";
import { cn } from "@/lib/utils";

type DetailTab = "history" | "progression" | "mitre" | "terminal";

export function SessionDetailView({
  session,
  onSessionChanged,
}: {
  session: SessionInfo;
  onSessionChanged?: () => void;
}) {
  const [activeTab, setActiveTab] = useState<DetailTab>("history");
  const [commands, setCommands] = useState<SessionCommandRecord[]>([]);
  const [progression, setProgression] =
    useState<AttackProgressionResponse | null>(null);
  const [ctiReport, setCtiReport] = useState<CTIReportResponse | null>(null);
  const [expandedCmds, setExpandedCmds] = useState<Record<number, boolean>>({});
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [actionBusy, setActionBusy] = useState<string | null>(null);
  const [actionFeedback, setActionFeedback] = useState<{
    type: "success" | "error";
    text: string;
  } | null>(null);
  const [resetOpen, setResetOpen] = useState(false);

  const loadDetails = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      try {
        const [cmdsRes, progRes, ctiRes] = await Promise.allSettled([
          getSessionCommands(session.session_id, signal),
          getSessionProgression(session.session_id, signal),
          getSessionCTI(session.session_id, signal),
        ]);

        if (signal?.aborted) return;

        if (cmdsRes.status === "fulfilled") {
          setCommands(cmdsRes.value);
        } else {
          throw cmdsRes.reason;
        }
        setProgression(progRes.status === "fulfilled" ? progRes.value : null);
        setCtiReport(ctiRes.status === "fulfilled" ? ctiRes.value : null);
      } catch (err) {
        if (signal?.aborted) return;
        setError(
          err instanceof ApiError
            ? err.detail
            : "Failed to load forensic session details."
        );
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [session.session_id]
  );

  useEffect(() => {
    const controller = new AbortController();
    setActionFeedback(null);
    setExpandedCmds({});
    loadDetails(controller.signal);
    return () => controller.abort();
  }, [loadDetails]);

  const handleCompleteCurate = async () => {
    setActionBusy("curate");
    setActionFeedback(null);
    try {
      const res = await completeSession(session.session_id);
      setActionFeedback({
        type: "success",
        text: res.knowledge_curated
          ? `Session '${session.session_id}' finalized and curated into ChromaDB long-term memory.`
          : `Session '${session.session_id}' finalized in SQLite (no validated high-confidence pattern qualified for ChromaDB embedding).`,
      });
      await loadDetails();
      onSessionChanged?.();
    } catch (err) {
      setActionFeedback({
        type: "error",
        text:
          err instanceof ApiError
            ? err.detail
            : "Failed to complete and curate session.",
      });
    } finally {
      setActionBusy(null);
    }
  };

  const handleReanalyze = async () => {
    setActionBusy("analyze");
    setActionFeedback(null);
    try {
      const updated = await analyzeSessionProgression(session.session_id);
      setProgression(updated);
      setActionFeedback({
        type: "success",
        text: "Attack progression re-evaluated and persisted.",
      });
    } catch (err) {
      setActionFeedback({
        type: "error",
        text:
          err instanceof ApiError
            ? err.detail
            : "Could not re-analyze progression.",
      });
    } finally {
      setActionBusy(null);
    }
  };

  const handleResetConfirm = async () => {
    setActionBusy("reset");
    setActionFeedback(null);
    try {
      await resetSession(session.session_id);
      setResetOpen(false);
      setActionFeedback({
        type: "success",
        text: `Session '${session.session_id}' reset to default Ubuntu state.`,
      });
      await loadDetails();
      onSessionChanged?.();
    } catch (err) {
      setResetOpen(false);
      setActionFeedback({
        type: "error",
        text:
          err instanceof ApiError ? err.detail : "Failed to reset session.",
      });
    } finally {
      setActionBusy(null);
    }
  };

  const toggleExpand = (id: number) => {
    setExpandedCmds((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const injectionCount = commands.filter((c) => c.is_injection).length;

  return (
    <>
      <Card>
        <CardHeader className="space-y-4 border-b border-white/[0.05] pb-4">
          <div className="flex flex-col gap-3 lg:flex-row lg:items-start lg:justify-between">
            <div className="space-y-1.5">
              <div className="flex flex-wrap items-center gap-2">
                <CardTitle className="font-mono text-base font-semibold text-primary">
                  Session {session.session_id}
                </CardTitle>
                {ctiReport && <SeverityBadge level={ctiReport.threat_level} />}
                {ctiReport && (
                  <Badge
                    variant="outline"
                    className="font-mono text-[11px] tabular-nums"
                  >
                    Score: {ctiReport.threat_score.toFixed(1)} / 10
                  </Badge>
                )}
                {progression && (
                  <Badge
                    variant="outline"
                    className={
                      progression.is_meaningful_attack_sequence
                        ? "border-red-500/40 bg-red-500/12 text-red-300 text-[11px]"
                        : "border-border bg-muted/50 text-muted-foreground text-[11px]"
                    }
                  >
                    {progression.is_meaningful_attack_sequence
                      ? "Meaningful Attack Sequence"
                      : "Isolated Probe / Benign"}
                  </Badge>
                )}
              </div>

              <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-xs text-muted-foreground">
                <span className="flex items-center gap-1.5">
                  <User className="size-3.5" />
                  {session.user}@{session.hostname}
                </span>
                <span className="flex items-center gap-1.5">
                  <Folder className="size-3.5" />
                  {session.cwd}
                </span>
                <span>Created {formatTimestamp(session.created_at)}</span>
                {progression && (
                  <span>
                    Duration {formatDuration(progression.duration_seconds)}
                  </span>
                )}
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <Button
                size="sm"
                variant="outline"
                disabled={actionBusy !== null}
                onClick={handleReanalyze}
              >
                {actionBusy === "analyze" ? (
                  <Loader2 className="mr-1.5 size-3.5 animate-spin" />
                ) : (
                  <RefreshCw className="mr-1.5 size-3.5" />
                )}
                Re-Analyze
              </Button>
              <Button
                size="sm"
                variant="outline"
                disabled={actionBusy !== null || commands.length === 0}
                onClick={handleCompleteCurate}
              >
                {actionBusy === "curate" ? (
                  <>
                    <Loader2 className="mr-1.5 size-3.5 animate-spin" />
                    <ShimmerText text="Curating..." />
                  </>
                ) : (
                  <>
                    <Brain className="mr-1.5 size-3.5 text-primary" />
                    Complete & Curate
                  </>
                )}
              </Button>
              <Button
                size="sm"
                variant="outline"
                render={
                  <Link
                    href={`/intelligence?session=${encodeURIComponent(
                      session.session_id
                    )}`}
                  />
                }
              >
                CTI Report
                <ExternalLink className="ml-1.5 size-3" />
              </Button>
              <Button
                size="sm"
                variant="destructive"
                disabled={actionBusy !== null}
                onClick={() => setResetOpen(true)}
              >
                <RotateCcw className="mr-1.5 size-3.5" />
                Reset
              </Button>
            </div>
          </div>

          {/* Compact summary strip */}
          <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
            <SummaryPill label="Commands" value={String(commands.length)} />
            <SummaryPill
              label="Progression Level"
              value={progression?.progression_level || "No Activity"}
            />
            <SummaryPill
              label="Attacker Posture"
              value={progression?.assessment?.current_posture || "—"}
            />
            <SummaryPill
              label="Prompt Injections"
              value={String(injectionCount)}
              alert={injectionCount > 0}
            />
          </div>

          {actionFeedback && (
            <div
              className={cn(
                "t-content-reveal flex items-center gap-2 rounded-xl border px-3.5 py-2.5 text-xs",
                actionFeedback.type === "success"
                  ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
                  : "border-red-500/35 bg-red-500/10 text-red-300"
              )}
            >
              {actionFeedback.type === "success" ? (
                <SuccessCheck
                  triggerKey={actionFeedback.text}
                  className="shrink-0 text-emerald-400"
                />
              ) : (
                <ShieldAlert className="size-4 shrink-0" />
              )}
              <span>{actionFeedback.text}</span>
            </div>
          )}

                {/* Sliding Sub-navigation Tabs (transitions-dev 16-tabs-sliding) */ }
                < div className = "pt-1" >
                <SlidingTabs<DetailTab>
                  value={activeTab}
                  onChange={setActiveTab}
                  tabs={[
                    {
                      id: "history",
                      label: `Command Replay (${commands.length})`,
                      icon: <Terminal className="size-3.5" />,
                    },
                    {
                      id: "progression",
                      label: "Attack Progression",
                      icon: <Activity className="size-3.5" />,
                    },
                    {
                      id: "mitre",
                      label: `MITRE & Security (${ctiReport?.techniques.length ?? 0})`,
                      icon: <ShieldAlert className="size-3.5" />,
                    },
                    {
                      id: "terminal",
                      label: "Interactive Shell",
                      icon: <Terminal className="size-3.5" />,
                    },
              ]}
            />
          </div>
        </CardHeader>

        <CardContent className="pt-5">
          {error ? (
            <ErrorBanner message={error} onRetry={() => loadDetails()} />
          ) : loading ? (
            <TableSkeleton rows={5} />
          ) : activeTab === "history" ? (
            commands.length === 0 ? (
              <EmptyState
                icon={<Terminal className="size-5" />}
                title="No commands recorded in this session"
                description="Switch to the Interactive Shell tab above to execute commands inside this session."
              />
            ) : (
              <div className="space-y-3">
                <div className="rounded-xl border border-border/80 bg-[#0d0d0d] p-4 font-mono text-xs">
                  <div className="mb-3 flex flex-wrap items-center justify-between gap-2 border-b border-border/70 pb-2 text-[11px] text-neutral-400">
                    <span>
                      Forensic Transcript · {session.user}@{session.hostname}
                    </span>
                    <span>{commands.length} command exchanges</span>
                  </div>

                  <div className="space-y-4">
                    {commands.map((cmd, index) => {
                      const expanded = Boolean(expandedCmds[cmd.id]);
                      const techList = (cmd.mitre_technique_ids || "")
                        .split(",")
                        .map((t) => t.trim())
                        .filter(Boolean);

                      return (
                        <div
                          key={cmd.id}
                          className="rounded-lg border border-border/70 bg-[#141414] p-3"
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="text-[10px] text-neutral-500">
                                #{index + 1}
                              </span>
                              <span className="font-semibold text-emerald-400">
                                {session.user}@{session.hostname}:
                                {cmd.cwd === `/home/${session.user}`
                                  ? "~"
                                  : cmd.cwd}
                                $
                              </span>
                              <span className="font-medium text-neutral-50">
                                {cmd.command}
                              </span>
                            </div>
                            <span className="text-[10px] text-neutral-500">
                              {formatTimestamp(cmd.timestamp)}
                            </span>
                          </div>

                          {/* Badges row */}
                          <div className="mt-2 flex flex-wrap items-center gap-1.5">
                            <HandlerBadge handledBy={cmd.handled_by} />
                            <CategoryBadge
                              category={cmd.attack_category}
                              label={cmd.attack_label}
                            />
                            {cmd.classification_confidence !== null && (
                              <Badge
                                variant="outline"
                                className="border-neutral-700 bg-neutral-900 font-mono text-[10px] text-neutral-300"
                              >
                                {formatConfidence(cmd.classification_confidence)}
                              </Badge>
                            )}
                            <MethodBadge method={cmd.classification_method} />
                            {cmd.is_uncertain && (
                              <Badge
                                variant="outline"
                                className="border-amber-500/40 bg-amber-500/10 text-[10px] text-amber-300"
                              >
                                Uncertain
                              </Badge>
                            )}
                            {cmd.is_injection && (
                              <Badge
                                variant="outline"
                                className="border-red-500/50 bg-red-500/20 text-[10px] font-semibold text-red-300"
                              >
                                <ShieldAlert className="mr-1 size-3" />
                                Prompt Injection Flag
                              </Badge>
                            )}
                          </div>

                          {/* Honeypot Response */}
                          {cmd.response && (
                            <pre className="mt-2.5 max-h-60 overflow-y-auto whitespace-pre-wrap break-words rounded border border-border/60 bg-[#0a0a0a] p-2.5 text-[11px] text-neutral-300">
                              {cmd.response}
                            </pre>
                          )}

                              {/* Smooth grid-rows accordion for forensic evidence */}
                              <TransitionAccordion
                                open={expanded}
                                onToggle={() => toggleExpand(cmd.id)}
                                trigger={<span>Evidence</span>}
                                className="mt-2.5"
                              >
                                <div className="mt-2 grid grid-cols-1 gap-2 rounded border border-border/70 bg-neutral-900/70 p-2.5 text-[11px] text-neutral-300 sm:grid-cols-3">
                                  <div>
                                    <span className="text-neutral-500">
                                      Exit Code:{" "}
                                    </span>
                                    <span className="font-semibold">
                                      {cmd.exit_code}
                                    </span>
                                  </div>
                                  <div>
                                    <span className="text-neutral-500">
                                      MITRE Tactic:{" "}
                                    </span>
                                    <span>{cmd.mitre_tactic_id || "N/A"}</span>
                                  </div>
                                  <div>
                                    <span className="text-neutral-500">
                                      Techniques:{" "}
                                    </span>
                                    <span>
                                      {techList.length > 0
                                        ? techList.join(", ")
                                        : "None mapped"}
                                    </span>
                                  </div>
                                </div>
                              </TransitionAccordion>
                            </div>
                          );
                    })}
                        </div>
                </div>
                </div>
                )
                ) : activeTab === "progression" ? (
                !progression || progression.total_commands === 0 ? (
                <EmptyState
                  icon={<Activity className="size-5" />}
                  title="No progression analysis available"
                  description="Execute commands in this session to reconstruct kill-chain progression, suspicious combinations, and behavioral shifts."
                />
                ) : (
                <div className="space-y-5">
                  {progression.assessment?.summary && (
                    <div className="rounded-xl border border-primary/25 bg-primary/8 p-4 text-xs leading-relaxed text-foreground">
                      <div className="mb-1 flex flex-wrap items-center gap-2 font-semibold text-primary">
                        <span>Behavioral Assessment</span>
                        <Badge variant="outline" className="text-[10px]">
                          {progression.assessment.sophistication_level}
                        </Badge>
                        <Badge variant="outline" className="font-mono text-[10px]">
                          Confidence:{" "}
                          {formatConfidence(
                            progression.assessment.overall_confidence
                          )}
                        </Badge>
                      </div>
                      <p className="text-muted-foreground">
                        {progression.assessment.summary}
                      </p>
                    </div>
                  )}

                  <AttackStagePipeline progression={progression} />

                  {/* Supporting stage evidence */}
                  {progression.stages.length > 0 && (
                    <div className="space-y-2">
                      <h4 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                        Stage Evidence & Provenance
                      </h4>
                      <div className="space-y-2">
                        {progression.stages.map((stage) => (
                          <div
                            key={`${stage.stage}-${stage.is_inferred}`}
                            className="rounded-xl border border-border/80 bg-background/50 p-3 text-xs"
                          >
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="font-semibold text-foreground">
                                  {stage.label}
                                </span>
                                <Badge variant="outline" className="font-mono text-[10px]">
                                  {stage.mitre_tactic_id}
                                </Badge>
                                <EvidenceOriginBadge
                                  isInferred={stage.is_inferred}
                                />
                              </div>
                              <span className="font-mono text-[11px] text-muted-foreground">
                                Confidence: {formatConfidence(stage.confidence)}
                              </span>
                            </div>
                            {stage.is_inferred && stage.inferred_reason && (
                              <p className="mt-1.5 text-amber-300/90">
                                Inference rationale: {stage.inferred_reason}
                              </p>
                            )}
                            {stage.evidence_commands.length > 0 && (
                              <div className="mt-2 flex flex-wrap gap-1.5">
                                {stage.evidence_commands.map((cmd, idx) => (
                                  <code
                                    key={idx}
                                    className="rounded bg-muted px-2 py-0.5 font-mono text-[11px]"
                                  >
                                    {cmd}
                                  </code>
                                ))}
                              </div>
                            )}
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
                )
                ) : activeTab === "mitre" ? (
                !ctiReport || ctiReport.techniques.length === 0 ? (
                <EmptyState
                  icon={<ShieldAlert className="size-5" />}
                  title="No MITRE ATT&CK techniques mapped"
                  description="No deterministic pattern matches or category inferences were recognized for this session."
                />
                ) : (
                <div className="space-y-3">
                  <CardDescription className="text-xs">
                    Techniques tagged{" "}
                    <span className="font-semibold text-emerald-400">
                      Observed
                    </span>{" "}
                    matched explicit command rules (`pattern_match`); techniques
                    tagged{" "}
                    <span className="font-semibold text-amber-400">Inferred</span>{" "}
                    came from classifier category fallback (`category_inference`).
                  </CardDescription>
                  <div className="space-y-2.5">
                    {ctiReport.techniques.map((t) => {
                      const isInferred = t.mapping_source !== "pattern_match";
                      const evidence =
                        t.supporting_evidence || t.evidence_commands || [];
                      return (
                        <div
                          key={t.technique_id}
                          className="rounded-xl border border-border/80 bg-background/50 p-3.5 text-xs space-y-2"
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex flex-wrap items-center gap-2">
                              <Badge
                                variant="outline"
                                className="border-primary/40 bg-primary/10 font-mono text-primary"
                              >
                                {t.technique_id}
                              </Badge>
                              <span className="font-semibold text-foreground">
                                {t.technique_name}
                              </span>
                              <Badge variant="secondary" className="text-[10px]">
                                {t.tactic_name} ({t.tactic_id})
                              </Badge>
                              <EvidenceOriginBadge isInferred={isInferred} />
                            </div>
                            <div className="flex items-center gap-2">
                              <span className="font-mono text-[11px] text-muted-foreground">
                                {formatConfidence(t.confidence)}
                              </span>
                              {t.reference_url && (
                                <a
                                  href={t.reference_url}
                                  target="_blank"
                                  rel="noreferrer"
                                  className="inline-flex items-center gap-1 text-primary hover:underline"
                                >
                                  MITRE
                                  <ExternalLink className="size-3" />
                                </a>
                              )}
                            </div>
                          </div>
                          {evidence.length > 0 && (
                            <div className="flex flex-wrap gap-1.5">
                              {evidence.map((ev, i) => (
                                <code
                                  key={i}
                                  className="rounded bg-muted px-2 py-0.5 font-mono text-[11px]"
                                >
                                  {ev}
                                </code>
                              ))}
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                </div>
                )
                ) : (
                <InteractiveTerminal
                  initialSessionId={session.session_id}
                  compact
                  onCommandExecuted={() => {
                    loadDetails();
                    onSessionChanged?.();
                  }}
                />
          )}
              </CardContent>
      </Card>

      <ConfirmDialog
        open={resetOpen}
        onOpenChange={setResetOpen}
        title={`Reset Session '${session.session_id}'?`}
        description="This permanently clears all recorded commands for this session in SQLite and resets its virtual filesystem, working directory, and summary."
        confirmLabel="Confirm Reset"
        loading={actionBusy === "reset"}
        onConfirm={handleResetConfirm}
      />
    </>
  );
}

function SummaryPill({
  label,
  value,
  alert = false,
}: {
  label: string;
  value: string;
  alert?: boolean;
}) {
  return (
    <div
      className={cn(
        "rounded-xl px-3 py-2",
        alert
          ? "bg-red-500/10 ring-1 ring-red-500/30"
          : "glass-tile"
      )}
    >
      <p className="text-[11px] text-muted-foreground">{label}</p>
      <p
        className={cn(
          "mt-0.5 truncate text-xs font-semibold",
          alert ? "text-red-300" : "text-foreground"
        )}
        title={value}
      >
        {value}
      </p>
    </div>
  );
}
