import type { LucideIcon } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { SubtleNumber } from "@/components/ui/transitions";
import { cn } from "@/lib/utils";

interface KpiCardProps {
  title: string;
  value: string | number | null | undefined;
  description: string;
  icon: LucideIcon;
  accent?: "default" | "cyan" | "red" | "amber" | "green";
  unavailable?: boolean;
  className?: string;
}

const ACCENT_ICON_TEXT: Record<NonNullable<KpiCardProps["accent"]>, string> = {
  default: "text-muted-foreground/50",
  cyan: "text-muted-foreground/50",
  red: "text-red-400/75",
  amber: "text-amber-400/75",
  green: "text-emerald-400/75",
};

export function KpiCard({
  title,
  value,
  description,
  icon: Icon,
  accent = "default",
  unavailable = false,
  className,
}: KpiCardProps) {
  const isUnavailable = unavailable || value === null || value === undefined;

  return (
    <Card
      className={cn(
        "transition-[background-color,box-shadow] duration-[var(--duration-fast)] ease-[var(--ease-smooth-out)] hover:bg-white/[0.055]",
        className
      )}
    >
      <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-1">
        <CardTitle className="text-xs font-normal text-muted-foreground">
          {title}
        </CardTitle>
        <Icon className={cn("size-3.5", ACCENT_ICON_TEXT[accent])} />
      </CardHeader>
      <CardContent className="space-y-1.5">
        <div
          className={cn(
            "text-2xl font-semibold tracking-tight tabular-nums text-foreground",
            isUnavailable && "text-muted-foreground"
          )}
        >
          {isUnavailable ? (
            "—"
          ) : typeof value === "number" ? (
            <SubtleNumber value={value} />
          ) : (
            value
          )}
        </div>
        <p className="text-xs leading-snug text-muted-foreground">
          {unavailable ? "Unavailable while backend is unreachable" : description}
        </p>
      </CardContent>
    </Card>
  );
}
