import { memo, useMemo } from "react";
import { AlertTriangle, ArrowRight, Repeat } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { EvidenceOriginBadge, SeverityBadge } from "@/components/dashboard/severity-badge";
import type { AttackProgressionResponse } from "@/types/api";
import { cn } from "@/lib/utils";
import { formatCategoryLabel, formatConfidence, formatTimestamp } from "@/lib/utils/format";

const KILL_CHAIN_STAGES = [
  { key: "reconnaissance", label: "Reconnaissance", tactic: "TA0043" },
  { key: "enumeration", label: "Enumeration", tactic: "TA0007" },
  { key: "initial_access", label: "Initial Access", tactic: "TA0001" },
  { key: "credential_access", label: "Credential Access", tactic: "TA0006" },
  { key: "privilege_escalation", label: "Privilege Escalation", tactic: "TA0004" },
  { key: "execution", label: "Execution", tactic: "TA0002" },
  { key: "persistence", label: "Persistence", tactic: "TA0003" },
  { key: "defense_evasion", label: "Defense Evasion", tactic: "TA0005" },
  { key: "lateral_movement", label: "Lateral Movement", tactic: "TA0008" },
  { key: "exfiltration", label: "Exfiltration", tactic: "TA0010" },
  { key: "prompt_injection", label: "Prompt Injection", tactic: "AML.T0051" },
];

export const AttackStagePipeline = memo(function AttackStagePipeline({
  progression,
  compact = false,
}: {
  progression: AttackProgressionResponse;
  compact?: boolean;
}) {
  const stageMap = useMemo(
    () => new Map(progression.stages.map((s) => [s.stage, s])),
    [progression.stages]
  );
  const skippedSet = useMemo(
    () => new Set(progression.skipped_stages),
    [progression.skipped_stages]
  );

  return (
    <div className="space-y-4">
      {/* Legend */}
      <div className="flex flex-wrap items-center gap-3 text-xs text-muted-foreground">
        <span className="flex items-center gap-1.5">
          <span className="size-2.5 rounded-full bg-emerald-500" />
          Directly Observed
        </span>
        <span className="flex items-center gap-1.5">
          <span className="size-2.5 rounded-full border border-dashed border-amber-400 bg-amber-500/30" />
          Inferred Pre-Requisite
        </span>
        <span className="flex items-center gap-1.5">
          <span className="size-2.5 rounded-full bg-muted-foreground/30" />
          Unobserved
        </span>
      </div>

      {/* Stage grid */}
      <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-3 lg:grid-cols-4 xl:grid-cols-6">
        {KILL_CHAIN_STAGES.map((stage) => {
          const rec = stageMap.get(stage.key);
          const isObserved = Boolean(rec && !rec.is_inferred);
          const isInferred = Boolean(rec && rec.is_inferred);
          const isSkipped = skippedSet.has(stage.key);

          return (
            <div
              key={stage.key}
              className={cn(
                "flex flex-col justify-between rounded-xl p-3 transition-colors",
                isObserved
                  ? "bg-emerald-500/10 ring-1 ring-emerald-500/30"
                  : isInferred
                    ? "border border-dashed border-amber-500/40 bg-amber-500/10"
                    : "glass-tile opacity-60"
              )}
            >
              <div className="space-y-1">
                <div className="flex items-center justify-between gap-1">
                  <span className="font-mono text-[10px] text-muted-foreground">
                    {stage.tactic}
                  </span>
                  {rec && <EvidenceOriginBadge isInferred={rec.is_inferred} />}
                </div>
                <p className="text-xs font-semibold text-foreground leading-snug">
                  {stage.label}
                </p>
              </div>

              <div className="mt-2.5 flex items-center justify-between text-[11px] text-muted-foreground">
                {rec ? (
                  <>
                    <span className="font-mono tabular-nums">
                      {rec.is_inferred
                        ? "Inferred"
                        : `${rec.command_count} cmd${rec.command_count === 1 ? "" : "s"}`}
                    </span>
                    <span className="font-mono tabular-nums">
                      {formatConfidence(rec.confidence)}
                    </span>
                  </>
                ) : (
                  <span>{isSkipped ? "Skipped" : "Not seen"}</span>
                )}
              </div>

              {rec && rec.revisit_count > 0 && (
                <div className="mt-1.5 flex items-center gap-1 text-[10px] text-sky-400">
                  <Repeat className="size-3" />
                  Revisited {rec.revisit_count}x
                </div>
              )}
            </div>
          );
        })}
      </div>

      {/* Skipped / Revisited callouts */}
      {(progression.skipped_stages.length > 0 ||
        progression.revisited_stages.length > 0) && (
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            {progression.skipped_stages.length > 0 && (
              <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 px-3.5 py-2.5 text-xs text-amber-200">
                <span className="font-semibold text-amber-300">
                  Bypassed / Skipped Stages:{" "}
                </span>
                {progression.skipped_stages.map(formatCategoryLabel).join(", ")}
              </div>
            )}
            {progression.revisited_stages.length > 0 && (
              <div className="rounded-xl border border-sky-500/30 bg-sky-500/10 px-3.5 py-2.5 text-xs text-sky-200">
                <span className="font-semibold text-sky-300">
                  Revisited Stages:{" "}
                </span>
                {progression.revisited_stages.map(formatCategoryLabel).join(", ")}
              </div>
            )}
          </div>
        )}

      {/* Suspicious command combinations */}
      {!compact && progression.suspicious_combinations.length > 0 && (
        <div className="space-y-2.5">
          <h4 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-muted-foreground">
            <AlertTriangle className="size-3.5 text-red-400" />
            Suspicious Multi-Command Combinations (
            {progression.suspicious_combinations.length})
          </h4>
          <div className="grid grid-cols-1 gap-2.5 lg:grid-cols-2">
            {progression.suspicious_combinations.map((combo, idx) => (
              <div
                key={`${combo.pattern_name}-${idx}`}
                className="rounded-xl glass-tile p-3.5 space-y-2"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <SeverityBadge level={combo.severity} />
                    <span className="text-xs font-semibold text-foreground">
                      {combo.pattern_name}
                    </span>
                  </div>
                  <span className="font-mono text-[11px] text-muted-foreground">
                    {formatConfidence(combo.confidence)}
                  </span>
                </div>
                <p className="text-xs text-muted-foreground">
                  {combo.description}
                </p>
                <div className="flex flex-wrap gap-1.5 pt-1">
                  {combo.matched_commands.map((cmd, i) => (
                    <code
                      key={i}
                      className="rounded-md border border-border bg-muted/60 px-2 py-0.5 font-mono text-[11px] text-foreground"
                    >
                      {cmd}
                    </code>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Behavioral shifts */}
      {!compact && progression.behavioural_shifts.length > 0 && (
        <div className="space-y-2.5">
          <h4 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
            Observed Behavioral Shifts ({progression.behavioural_shifts.length})
          </h4>
          <div className="space-y-2">
            {progression.behavioural_shifts.map((shift, idx) => (
              <div
                key={idx}
                className="flex flex-col gap-2 rounded-xl glass-tile px-3.5 py-2.5 text-xs sm:flex-row sm:items-center sm:justify-between"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <Badge variant="outline" className="font-mono text-[11px]">
                    {formatCategoryLabel(shift.from_stage)}
                  </Badge>
                  <ArrowRight className="size-3.5 text-muted-foreground" />
                  <Badge variant="outline" className="font-mono text-[11px] border-primary/40 text-primary">
                    {formatCategoryLabel(shift.to_stage)}
                  </Badge>
                  <span className="text-muted-foreground">
                    {shift.description}
                  </span>
                </div>
                <div className="flex shrink-0 items-center gap-2 font-mono text-[11px] text-muted-foreground">
                  <Badge variant="secondary" className="text-[10px]">
                    {shift.velocity}
                  </Badge>
                  <span>{formatTimestamp(shift.timestamp)}</span>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
});
