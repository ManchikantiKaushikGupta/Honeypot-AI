"use client";

import { useMemo } from "react";
import { Cell, Pie, PieChart } from "recharts";
import { ShieldAlert } from "lucide-react";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  type ChartConfig,
  ChartContainer,
  ChartTooltip,
  ChartTooltipContent,
} from "@/components/ui/chart";
import { EmptyState } from "@/components/dashboard/state-panels";
import type { CategoryDistributionItem, CategoryInfo } from "@/types/api";
import { formatCategoryLabel } from "@/lib/utils/format";

const MONOCHROME_PALETTE = [
  "#e5e5e5",
  "#a3a3a3",
  "#737373",
  "#525252",
  "#d4d4d4",
  "#404040",
  "#8a8a8a",
  "#666666",
];

const chartConfig = {
  count: {
    label: "Observed Commands",
    color: "#e5e5e5",
  },
} satisfies ChartConfig;

export function CategoryDistributionChart({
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
    <Card className={className}>
      <CardHeader className="flex flex-row items-start justify-between gap-2">
        <div className="space-y-1">
          <CardTitle className="text-sm font-medium text-foreground">
            {title}
          </CardTitle>
          <CardDescription className="text-xs text-muted-foreground">
            {description}
          </CardDescription>
        </div>
        {total > 0 && (
          <span className="rounded-md bg-white/[0.04] px-2 py-0.5 font-mono text-[11px] tabular-nums text-muted-foreground ring-1 ring-white/[0.06]">
            {total.toLocaleString()}
          </span>
        )}
      </CardHeader>
      <CardContent>
        {rows.length === 0 ? (
          <EmptyState
            icon={<ShieldAlert className="size-5" />}
            title="No classified commands yet"
            description="Attack category frequencies will appear once commands are processed by the honeypot classifier."
            className="py-12"
          />
        ) : (
          <div className="flex flex-col items-center gap-4">
            <ChartContainer
              className="mx-auto h-[175px] w-full max-w-[195px] aspect-square"
              config={chartConfig}
            >
              <PieChart>
                <ChartTooltip
                  content={<ChartTooltipContent indicator="dot" />}
                />
                <Pie
                  data={rows}
                  dataKey="count"
                  nameKey="label"
                  innerRadius={52}
                  outerRadius={78}
                  paddingAngle={4}
                  cornerRadius={5}
                  strokeWidth={0}
                >
                  {rows.map((entry) => (
                    <Cell key={entry.category} fill={entry.fill} />
                  ))}
                </Pie>
              </PieChart>
            </ChartContainer>

            <div className="grid w-full grid-cols-1 gap-x-3 gap-y-1 sm:grid-cols-2">
              {rows.slice(0, 8).map((entry) => {
                const pct =
                  total > 0 ? Math.round((entry.count / total) * 100) : 0;
                return (
                  <div
                    key={entry.category}
                    className="flex items-center justify-between gap-2 rounded-lg px-2 py-1 text-xs hover:bg-white/[0.04]"
                  >
                    <div className="flex min-w-0 items-center gap-2">
                      <span
                        className="size-2 shrink-0 rounded-full"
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
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
