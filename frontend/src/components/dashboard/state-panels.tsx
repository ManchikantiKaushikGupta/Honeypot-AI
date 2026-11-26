import type { ReactNode } from "react";
import { AlertTriangle, Inbox, RefreshCw } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { cn } from "@/lib/utils";

export function SectionHeader({
  title,
  description,
  actions,
  className,
}: {
  title: string;
  description?: string;
  actions?: ReactNode;
  className?: string;
}) {
  return (
    <div
      className={cn(
        "flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between",
        className
      )}
    >
          <div className="t-stagger is-shown space-y-0.5">
            <h1 className="t-stagger-line text-base font-medium tracking-tight text-foreground">
              {title}
            </h1>
            {description && (
          <p className="t-stagger-line t-stagger-line--2 text-xs text-muted-foreground">
            {description}
          </p>
            )}
          </div>
          {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
      </div>
      );
}

      export function ErrorBanner({
        title = "Backend Connection Error",
        message,
        onRetry,
        className,
}: {
        title ?: string;
      message: string;
  onRetry?: () => void;
      className?: string;
}) {
  return (
      <div
        role="alert"
        className={cn(
          "t-content-reveal flex flex-col gap-3 rounded-2xl bg-red-500/10 p-4 text-sm text-red-200 ring-1 ring-red-500/25 backdrop-blur-md sm:flex-row sm:items-center sm:justify-between",
          className
        )}
      >
        <div className="flex items-start gap-3">
          <AlertTriangle className="mt-0.5 size-4 shrink-0 text-red-400" />
          <div className="space-y-0.5">
            <p className="font-medium text-red-300">{title}</p>
            <p className="text-xs text-red-200/80">{message}</p>
          </div>
        </div>
        {onRetry && (
          <Button
            size="sm"
            variant="ghost"
            onClick={onRetry}
            className="shrink-0 bg-red-500/15 text-red-200 ring-1 ring-red-500/30 hover:bg-red-500/25"
          >
            <RefreshCw className="mr-1.5 size-3.5" />
            Retry
          </Button>
        )}
      </div>
      );
}

      export function EmptyState({
        icon,
        title,
        description,
        action,
        className,
}: {
        icon ?: ReactNode;
      title: string;
      description: string;
      action?: ReactNode;
      className?: string;
}) {
  return (
      <div
        className={cn(
          "t-stagger is-shown flex flex-col items-center justify-center rounded-2xl glass-tile px-6 py-10 text-center",
          className
        )}
      >
        <div className="mb-3 flex size-10 items-center justify-center rounded-xl bg-white/[0.05] text-muted-foreground ring-1 ring-white/[0.06]">
          {icon ?? <Inbox className="size-5" />}
        </div>
          <h3 className="t-stagger-line text-sm font-medium text-foreground">
            {title}
          </h3>
          <p className="t-stagger-line t-stagger-line--2 mt-1 max-w-md text-xs leading-relaxed text-muted-foreground">
            {description}
          </p>
          {action && (
            <div className="t-stagger-line t-stagger-line--3 mt-4">{action}</div>
          )}
      </div>
      );
}

      export function KpiGridSkeleton({count = 4}: {count ?: number}) {
  return (
        <div className="t-skel-pulse grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
          {Array.from({ length: count }).map((_, i) => (
            <Card key={i}>
              <CardContent className="space-y-3 p-5">
                <div className="flex items-center justify-between">
                  <Skeleton className="h-3.5 w-28" />
                  <Skeleton className="size-4 rounded" />
                </div>
                <Skeleton className="h-7 w-20" />
                <Skeleton className="h-3 w-40" />
              </CardContent>
            </Card>
          ))}
        </div>
        );
}

        export function ChartCardSkeleton({className}: {className ?: string}) {
  return (
          <Card className={cn("t-skel-pulse", className)}>
            <CardContent className="space-y-4 p-5">
              <div className="space-y-1.5">
                <Skeleton className="h-4 w-44" />
                <Skeleton className="h-3 w-64" />
              </div>
              <Skeleton className="h-56 w-full rounded-xl" />
            </CardContent>
          </Card>
          );
}

          export function TableSkeleton({rows = 5}: {rows ?: number}) {
  return (
            <div className="t-skel-pulse space-y-2.5 p-1">
              {Array.from({ length: rows }).map((_, idx) => (
                <Skeleton key={idx} className="h-10 w-full rounded-lg" />
              ))}
            </div>
            );
}
