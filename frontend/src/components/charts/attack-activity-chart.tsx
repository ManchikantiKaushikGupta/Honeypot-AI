"use client";

import { memo, useId, useMemo } from "react";
import { Area, AreaChart, CartesianGrid, XAxis, YAxis } from "recharts";
import { Activity } from "lucide-react";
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
import { getTimeRangeCutoffMs, type TimeRangeValue } from "@/lib/utils/format";

export interface CommandTimePoint {
  timestamp: string;
  attack_category: string | null;
  is_injection?: boolean;
}

interface BucketRow {
  bucketKey: string;
  label: string;
  commands: number;
  classified: number;
}

const HOUR_BUCKET_FORMATTER = new Intl.DateTimeFormat("en-US", {
  month: "short",
  day: "2-digit",
  hour: "2-digit",
  hour12: false,
});

const DAY_BUCKET_FORMATTER = new Intl.DateTimeFormat("en-US", {
  month: "short",
  day: "2-digit",
});

const COMMANDS_ACTIVE_DOT = { r: 3.5, fill: "#fafafa", strokeWidth: 0 } as const;
const CLASSIFIED_ACTIVE_DOT = { r: 3.5, fill: "#f59e0b", strokeWidth: 0 } as const;

const chartConfig = {
  commands: {
    label: "Total Commands",
    color: "#d4d4d4",
  },
  classified: {
    label: "Classified Threats",
    color: "#f59e0b",
  },
} satisfies ChartConfig;

export const AttackActivityChart = memo(function AttackActivityChart({
  events,
  timeRange,
  className,
}: {
  events: CommandTimePoint[];
  timeRange: TimeRangeValue;
  className?: string;
}) {
  const uid = useId().replace(/:/g, "");
  const cmdGrad = `cmd-area-${uid}`;
  const clsGrad = `cls-area-${uid}`;

  const buckets = useMemo<BucketRow[]>(() => {
    if (events.length === 0) return [];

    const cutoffMs = getTimeRangeCutoffMs(timeRange);
    const parsedEvents: Array<{ ms: number; isThreat: boolean }> = [];
    let minMs = Infinity;
    let maxMs = -Infinity;

    for (let i = 0; i < events.length; i += 1) {
      const ev = events[i];
      if (!ev.timestamp) continue;
      const ms = Date.parse(ev.timestamp);
      if (Number.isNaN(ms)) continue;
      if (cutoffMs !== null && ms < cutoffMs) continue;
      if (ms < minMs) minMs = ms;
      if (ms > maxMs) maxMs = ms;
      parsedEvents.push({
        ms,
        isThreat:
          Boolean(ev.attack_category && ev.attack_category !== "unknown") ||
          Boolean(ev.is_injection),
      });
    }

    if (parsedEvents.length === 0) return [];

    const spanMs = maxMs - minMs;
    const useMinuteBuckets = spanMs <= 2 * 3600 * 1000;
    const useHourBuckets =
      !useMinuteBuckets && (timeRange === "24h" || spanMs <= 48 * 3600 * 1000);

    const map = new Map<string, BucketRow>();

    for (let i = 0; i < parsedEvents.length; i += 1) {
      const { ms, isThreat } = parsedEvents[i];
      const d = new Date(ms);

      const year = d.getFullYear();
      const month = String(d.getMonth() + 1).padStart(2, "0");
      const day = String(d.getDate()).padStart(2, "0");

      let key: string;
      let existing: BucketRow | undefined;

      if (useMinuteBuckets) {
        const hrs = String(d.getHours()).padStart(2, "0");
        const minBucket = String(Math.floor(d.getMinutes() / 5) * 5).padStart(2, "0");
        key = `${year}-${month}-${day}T${hrs}:${minBucket}`;
        existing = map.get(key);
        if (!existing) {
          existing = {
            bucketKey: key,
            label: `${hrs}:${minBucket}`,
            commands: 0,
            classified: 0,
          };
          map.set(key, existing);
        }
      } else if (useHourBuckets) {
        const hrs = String(d.getHours()).padStart(2, "0");
        key = `${year}-${month}-${day}T${hrs}:00`;
        existing = map.get(key);
        if (!existing) {
          existing = {
            bucketKey: key,
            label: HOUR_BUCKET_FORMATTER.format(d),
            commands: 0,
            classified: 0,
          };
          map.set(key, existing);
        }
      } else {
        key = `${year}-${month}-${day}`;
        existing = map.get(key);
        if (!existing) {
          existing = {
            bucketKey: key,
            label: DAY_BUCKET_FORMATTER.format(d),
            commands: 0,
            classified: 0,
          };
          map.set(key, existing);
        }
      }

      existing.commands += 1;
      if (isThreat) {
        existing.classified += 1;
      }
    }

    return Array.from(map.values()).sort((a, b) =>
      a.bucketKey.localeCompare(b.bucketKey)
    );
  }, [events, timeRange]);

  return (
    <Card className={className}>
      <CardHeader className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
        <div className="min-w-0 space-y-1">
          <CardTitle>Attack activity volume</CardTitle>
          <CardDescription>
            Commands and classified threats aggregated from recorded session
            timestamps.
          </CardDescription>
        </div>
        {buckets.length > 0 && (
          <div className="flex shrink-0 items-center gap-3 text-xs text-muted-foreground">
            <span className="flex items-center gap-1.5">
              <span className="size-2 rounded-full bg-neutral-300" />
              Commands
            </span>
            <span className="flex items-center gap-1.5">
              <span className="size-2 rounded-full bg-amber-500" />
              Classified Threats
            </span>
          </div>
        )}
      </CardHeader>
      <CardContent>
        {buckets.length === 0 ? (
          <EmptyState
            icon={<Activity className="size-5" />}
            title="No command activity in this time window"
            description="Execute commands in the Interactive Terminal or switch the time range to inspect recorded attacker sessions."
            className="py-12"
          />
        ) : (
          <ChartContainer
            className="h-[265px] w-full aspect-auto"
            config={chartConfig}
          >
            <AreaChart
              accessibilityLayer
              data={buckets}
              margin={{ left: 4, right: 8, top: 8, bottom: 0 }}
            >
              <defs>
                <linearGradient id={cmdGrad} x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="var(--chart-2)" stopOpacity={0.42} />
                  <stop offset="55%" stopColor="var(--chart-2)" stopOpacity={0.12} />
                  <stop offset="100%" stopColor="var(--chart-2)" stopOpacity={0} />
                </linearGradient>
                <linearGradient id={clsGrad} x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#f59e0b" stopOpacity={0.22} />
                  <stop offset="100%" stopColor="#f59e0b" stopOpacity={0} />
                </linearGradient>
              </defs>
              <CartesianGrid
                className="stroke-border"
                vertical={false}
              />
              <XAxis
                dataKey="label"
                axisLine={false}
                tickLine={false}
                tickMargin={8}
                minTickGap={24}
              />
              <YAxis
                allowDecimals={false}
                axisLine={false}
                tickLine={false}
                tickMargin={8}
                width={32}
              />
              <ChartTooltip
                cursor={false}
                content={<ChartTooltipContent indicator="line" />}
              />
              <Area
                type="natural"
                dataKey="commands"
                stroke="var(--chart-2)"
                strokeWidth={2}
                fill={`url(#${cmdGrad})`}
                dot={false}
                activeDot={COMMANDS_ACTIVE_DOT}
                {...CHART_ANIMATION}
              />
              <Area
                type="natural"
                dataKey="classified"
                stroke="#f59e0b"
                strokeOpacity={0.85}
                strokeWidth={1.75}
                fill={`url(#${clsGrad})`}
                dot={false}
                activeDot={CLASSIFIED_ACTIVE_DOT}
                {...CHART_ANIMATION}
              />
            </AreaChart>
          </ChartContainer>
        )}
      </CardContent>
    </Card>
  );
});
