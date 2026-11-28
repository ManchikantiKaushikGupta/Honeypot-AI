"use client";

import { memo, useMemo } from "react";
import { Cell, Pie, PieChart } from "recharts";
import { Cpu } from "lucide-react";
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
import type { MethodDistributionItem } from "@/types/api";

const METHOD_COLORS: Record<string, string> = {
  "rule-based": "#e5e5e5",
  ml: "#a3a3a3",
  ensemble: "#525252",
};

const chartConfig = {
  count: { label: "Commands" },
  "rule-based": { label: "Rule-Based", color: "#e5e5e5" },
  ml: { label: "ML Classifier", color: "#a3a3a3" },
  ensemble: { label: "Ensemble", color: "#525252" },
} satisfies ChartConfig;

export const MethodDistributionChart = memo(function MethodDistributionChart({
  methods,
  className,
}: {
  methods: MethodDistributionItem[];
  className?: string;
}) {
  const data = useMemo(() => {
    const palette = ["#e5e5e5", "#a3a3a3", "#737373", "#525252"];
    return methods
      .filter((m) => m.count > 0)
      .map((m, i) => ({
        method: m.method,
        label:
          m.method === "rule-based"
            ? "Rule-Based"
            : m.method === "ml"
              ? "ML (TF-IDF + LR)"
              : m.method.charAt(0).toUpperCase() + m.method.slice(1),
        count: m.count,
        fill: METHOD_COLORS[m.method.toLowerCase()] ?? palette[i % palette.length],
      }));
  }, [methods]);

  const total = useMemo(
    () => data.reduce((sum, item) => sum + item.count, 0),
    [data]
  );

  return (
    <Card className={className}>
      <CardHeader>
        <CardTitle className="text-sm font-medium text-foreground">
          Classification method breakdown
        </CardTitle>
        <CardDescription className="text-xs text-muted-foreground">
          Distribution across rule-based, ML, and ensemble classification runs.
        </CardDescription>
      </CardHeader>
      <CardContent>
        {data.length === 0 ? (
          <EmptyState
            icon={<Cpu className="size-5" />}
            title="No classification method data"
            description="Run commands in the honeypot to record rule-based, ML, or ensemble classifier telemetry."
            className="py-10"
          />
        ) : (
          <div className="grid grid-cols-1 items-center gap-4 sm:grid-cols-2">
            <ChartContainer
              className="mx-auto h-[185px] w-full max-w-[195px] aspect-square"
              config={chartConfig}
            >
              <PieChart>
                <ChartTooltip
                  content={<ChartTooltipContent indicator="dot" />}
                />
                <Pie
                  data={data}
                  dataKey="count"
                  nameKey="label"
                  innerRadius={52}
                  outerRadius={78}
                  paddingAngle={4}
                  cornerRadius={5}
                  strokeWidth={0}
                  {...CHART_ANIMATION}
                >
                  {data.map((entry) => (
                    <Cell key={entry.method} fill={entry.fill} />
                  ))}
                </Pie>
              </PieChart>
            </ChartContainer>

            <div className="space-y-2">
              {data.map((item) => {
                const pct =
                  total > 0 ? Math.round((item.count / total) * 100) : 0;
                return (
                  <div
                    key={item.method}
                    className="flex items-center justify-between rounded-xl glass-tile px-3 py-2 text-xs"
                  >
                    <div className="flex items-center gap-2">
                      <span
                        className="size-2.5 rounded-full"
                        style={{ backgroundColor: item.fill }}
                      />
                      <span className="font-medium text-foreground">
                        {item.label}
                      </span>
                    </div>
                    <div className="flex items-center gap-2 font-mono tabular-nums">
                      <span className="text-foreground">{item.count}</span>
                      <span className="text-muted-foreground">({pct}%)</span>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  );
});
