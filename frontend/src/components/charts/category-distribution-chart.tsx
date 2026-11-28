"use client";

import { memo, useMemo } from "react";
import { Cell, LabelList, Pie, PieChart } from "recharts";
import { ShieldAlert } from "lucide-react";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  CHART_ANIMATION,
  type ChartConfig,
  ChartContainer,
  ChartTooltip,
  ChartTooltipContent,
} from "@/components/ui/chart";
import { EmptyState } from "@/components/dashboard/state-panels";
import type { CategoryDistributionItem, CategoryInfo } from "@/types/api";
import { formatCategoryLabel } from "@/lib/utils/format";
import { cn } from "@/lib/utils";

const MONOCHROME_PALETTE = [
  "#e5e5e5",
  "#737373",
  "#404040",
  "#a3a3a3",
  "#525252",
  "#d4d4d4",
  "#8a8a8a",
  "#333333",
];

const chartConfig = {
  count: {
    label: "Observed Commands",
    color: "#e5e5e5",
  },
} satisfies ChartConfig;

export const CategoryDistributionChart = memo(function CategoryDistributionChart({
  distribution,
  categories,
  title = "Attack classification",
  description = "Share of observed commands by recognized category.",
  className,
}: {
  distribution: CategoryDistributionItem[];
  categories?: CategoryInfo[];
  title?: string;
  description?: string;
  className?: string;
}) {
  const rows = useMemo(() => {
    const labelMap = new Map((categories || []).map((c) => [c.key, c.label]));
    return [...distribution]
      .filter((item) => item.count > 0)
      .sort((a, b) => b.count - a.count)
      .map((item, idx) => {
        const rawLabel =
          labelMap.get(item.category) || formatCategoryLabel(item.category);
        const shortLabel =
          item.category === "unknown" ? "Unknown / Unclassified" : rawLabel;
        return {
          category: item.category,
          label: shortLabel,
          count: item.count,
          fill: MONOCHROME_PALETTE[idx % MONOCHROME_PALETTE.length],
        };
      });
  }, [distribution, categories]);

  const total = useMemo(
    () => rows.reduce((sum, r) => sum + r.count, 0),
    [rows]
  );

  return (
    <Card className={cn("flex flex-col", className)}>
      <CardHeader className="flex flex-row items-start justify-between gap-2 pb-0">
        <div className="space-y-1">
          <CardTitle>{title}</CardTitle>
          <CardDescription>{description}</CardDescription>
        </div>
        {total > 0 && (
          <span className="shrink-0 rounded-md border border-border bg-muted/60 px-2 py-0.5 font-mono text-[11px] tabular-nums text-muted-foreground">
            {total.toLocaleString()}
          </span>
        )}
      </CardHeader>
      <CardContent className="my-auto flex flex-col items-center gap-3">
        {rows.length === 0 ? (
          <EmptyState
            icon={<ShieldAlert className="size-5" />}
            title="No classified commands yet"
            description="Attack category frequencies will appear once commands are processed by the honeypot classifier."
            className="py-12"
          />
        ) : (
          <>
            <ChartContainer
              className="mx-auto aspect-square h-[185px] w-full max-w-[205px]"
              config={chartConfig}
            >
              <PieChart accessibilityLayer>
                <ChartTooltip
                  content={<ChartTooltipContent indicator="dot" />}
                />
                <Pie
                  data={rows}
                  dataKey="count"
                  nameKey="label"
                  innerRadius={36}
                  outerRadius="88%"
                  cornerRadius={8}
                  stroke="var(--card)"
                  strokeWidth={4}
                  {...CHART_ANIMATION}
                >
                  {rows.map((entry) => (
                    <Cell key={entry.category} fill={entry.fill} />
                  ))}
                  <LabelList
                    dataKey="count"
                    position="inside"
                    stroke="none"
                    className="fill-background text-[11px] font-medium"
                    formatter={(value: unknown) => {
                      const n = Number(value);
                      if (!Number.isFinite(n) || total <= 0) return "";
                      const pct = Math.round((n / total) * 100);
                      return pct >= 12 ? `${pct}%` : "";
                    }}
                  />
                </Pie>
              </PieChart>
            </ChartContainer>

            <div className="flex w-full flex-col gap-1">
              {rows.slice(0, 5).map((entry) => {
                const pct =
                  total > 0 ? Math.round((entry.count / total) * 100) : 0;
                return (
                  <div
                    key={entry.category}
                    className="flex items-center justify-between gap-2 rounded-md px-1.5 py-0.5 text-xs hover:bg-muted/50"
                  >
                    <div className="flex min-w-0 items-center gap-2">
                      <span
                        className="size-2 shrink-0 rounded-[2px]"
                        style={{ backgroundColor: entry.fill }}
                      />
                      <span
                        className="truncate text-muted-foreground"
                        title={entry.label}
                      >
                        {entry.label}
                      </span>
                    </div>
                    <span className="shrink-0 font-mono text-[11px] tabular-nums text-foreground">
                      {entry.count}{" "}
                      <span className="text-muted-foreground">({pct}%)</span>
                    </span>
                  </div>
                );
              })}
              {rows.length > 5 && (
                <p className="px-1.5 pt-0.5 text-[11px] text-muted-foreground">
                  +{rows.length - 5} additional categories
                </p>
              )}
            </div>
          </>
        )}
      </CardContent>
    </Card>
  );
});
