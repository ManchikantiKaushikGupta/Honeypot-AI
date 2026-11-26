import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";
import { formatCategoryLabel } from "@/lib/utils/format";

export function SeverityBadge({
  level,
  className,
}: {
  level: string | null | undefined;
  className?: string;
}) {
  const normalized = (level || "LOW").toUpperCase();
  const styles =
    normalized === "CRITICAL"
      ? "border-red-500/40 bg-red-500/15 text-red-400"
      : normalized === "HIGH"
      ? "border-amber-500/40 bg-amber-500/15 text-amber-400"
      : normalized === "MEDIUM"
      ? "border-sky-500/40 bg-sky-500/15 text-sky-400"
      : "border-emerald-500/40 bg-emerald-500/15 text-emerald-400";

  return (
    <Badge
      variant="outline"
      className={cn(
        "rounded-md px-2 py-0.5 text-[11px] font-semibold tracking-wide",
        styles,
        className
      )}
    >
      {normalized}
    </Badge>
  );
}

export function CategoryBadge({
  category,
  label,
  className,
}: {
  category: string | null | undefined;
  label?: string | null;
  className?: string;
}) {
  const key = (category || "unknown").toLowerCase();
  const display = label || formatCategoryLabel(key);
  const styles =
    key === "privilege_escalation" ||
    key === "exfiltration" ||
    key === "prompt_injection"
      ? "border-red-500/35 bg-red-500/12 text-red-300"
      : key === "credential_access" ||
        key === "payload_delivery" ||
        key === "execution" ||
        key === "persistence" ||
        key === "defense_evasion" ||
        key === "lateral_movement"
      ? "border-amber-500/35 bg-amber-500/12 text-amber-300"
      : key === "reconnaissance" || key === "enumeration"
      ? "border-sky-500/35 bg-sky-500/12 text-sky-300"
      : "border-border bg-muted/60 text-muted-foreground";

  return (
    <Badge
      variant="outline"
      className={cn("rounded-md px-2 py-0.5 text-[11px] font-medium", styles, className)}
    >
      {display}
    </Badge>
  );
}

export function HandlerBadge({
  handledBy,
  className,
}: {
  handledBy: string | null | undefined;
  className?: string;
}) {
  const val = (handledBy || "deterministic").toLowerCase();
  const isLlm = val === "llm";
  return (
    <Badge
      variant="outline"
      className={cn(
        "rounded-md px-2 py-0.5 font-mono text-[10px] uppercase",
        isLlm
          ? "border-cyan-500/35 bg-cyan-500/12 text-cyan-300"
          : "border-slate-500/35 bg-slate-500/12 text-slate-300",
        className
      )}
    >
      {isLlm ? "LLM" : val === "deterministic" ? "VFS / Deterministic" : val}
    </Badge>
  );
}

export function MethodBadge({
  method,
  className,
}: {
  method: string | null | undefined;
  className?: string;
}) {
  const val = (method || "rule-based").toLowerCase();
  const styles = val.includes("ensemble")
    ? "border-emerald-500/35 bg-emerald-500/12 text-emerald-300"
    : val.includes("ml")
    ? "border-cyan-500/35 bg-cyan-500/12 text-cyan-300"
    : "border-sky-500/35 bg-sky-500/12 text-sky-300";

  return (
    <Badge
      variant="outline"
      className={cn("rounded-md px-1.5 py-0.5 font-mono text-[10px] uppercase", styles, className)}
    >
      {method || "rule-based"}
    </Badge>
  );
}

export function ValidationBadge({
  status,
  className,
}: {
  status: string | null | undefined;
  className?: string;
}) {
  const s = (status || "unvalidated").toLowerCase();
  const styles = s.startsWith("valid_public") || s === "valid_syntax"
    ? "border-emerald-500/35 bg-emerald-500/12 text-emerald-300"
    : s.startsWith("valid_")
    ? "border-sky-500/35 bg-sky-500/12 text-sky-300"
    : s === "invalid"
    ? "border-red-500/35 bg-red-500/12 text-red-300"
    : "border-amber-500/35 bg-amber-500/12 text-amber-300";

  return (
    <Badge
      variant="outline"
      className={cn("rounded-md px-2 py-0.5 font-mono text-[10px]", styles, className)}
    >
      {s.replace(/_/g, " ")}
    </Badge>
  );
}

export function EvidenceOriginBadge({
  isInferred,
  className,
}: {
  isInferred: boolean;
  className?: string;
}) {
  return (
    <Badge
      variant="outline"
      className={cn(
        "rounded-md px-2 py-0.5 text-[10px] font-medium uppercase tracking-wide",
        isInferred
          ? "border-amber-500/40 bg-amber-500/10 text-amber-300"
          : "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
        className
      )}
    >
      {isInferred ? "Inferred" : "Observed"}
    </Badge>
  );
}
