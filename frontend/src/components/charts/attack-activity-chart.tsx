"use client";

import { useId, useMemo } from "react";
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
  type ChartConfig,
  ChartContainer,
  ChartTooltip,
  ChartTooltipContent,
} from "@/components/ui/chart";
import { EmptyState } from "@/components/dashboard/state-panels";
import { isWithinTimeRange, type TimeRangeValue } from "@/lib/utils/format";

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

export function AttackActivityChart({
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
    const filtered = events.filter(
      (e) => Boolean(e.timestamp) && isWithinTimeRange(e.timestamp, timeRange)
    );
    if (filtered.length === 0) return [];

    const timestamps = filtered
      .map((e) => new Date(e.timestamp).getTime())
      .filter((t) => !Number.isNaN(t))
      .sort((a, b) => a - b);

    if (timestamps.length === 0) return [];

    const spanMs = timestamps[timestamps.length - 1] - timestamps[0];
    const useMinuteBuckets = spanMs <= 2 * 3600 * 1000;
    const useHourBuckets =
      !useMinuteBuckets && (timeRange === "24h" || spanMs <= 48 * 3600 * 1000);

    const map = new Map<string, BucketRow>();

    for (const ev of filtered) {
      const d = new Date(ev.timestamp);
      if (Number.isNaN(d.getTime())) continue;

      let key: string;
      let label: string;

      if (useMinuteBuckets) {
        const minBucket = Math.floor(d.getMinutes() / 5) * 5;
        key = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(
          2,
          "0"
        )}-${String(d.getDate()).padStart(2, "0")}T${String(
          d.getHours()
        ).padStart(2, "0")}:${String(minBucket).padStart(2, "0")}`;
        label = `${String(d.getHours()).padStart(2, "0")}:${String(
          minBucket
        ).padStart(2, "0")}`;
      } else if (useHourBuckets) {
        key = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(
          2,
          "0"
        )}-${String(d.getDate()).padStart(2, "0")}T${String(
          d.getHours()
        ).padStart(2, "0")}:00`;
        label = new Intl.DateTimeFormat("en-US", {
          month: "short",
          day: "2-digit",
          hour: "2-digit",
          hour12: false,
        }).format(d);
      } else {
        key = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(
          2,
          "0"
        )}-${String(d.getDate()).padStart(2, "0")}`;
        label = new Intl.DateTimeFormat("en-US", {
          month: "short",
          day: "2-digit",
        }).format(d);
      }

      const existing = map.get(key) ?? {
        bucketKey: key,
        label,
        commands: 0,
        classified: 0,
      };
      existing.commands += 1;
      if (
        (ev.attack_category && ev.attack_category !== "unknown") ||
        ev.is_injection
      ) {
        existing.classified += 1;
      }
      map.set(key, existing);
    }

    return Array.from(map.values()).sort((a, b) =>
      a.bucketKey.localeCompare(b.bucketKey)
    );
  }, [events, timeRange]);

  return (
    <Card className={className}>
      <CardHeader className="flex flex-col gap-1 sm:flex-row sm:items-center sm:justify-between">
        <div className="space-y-1">
          <CardTitle className="text-sm font-medium text-foreground">
            Attack activity volume
          </CardTitle>
          <CardDescription className="text-xs text-muted-foreground">
            Commands and classified threats aggregated from recorded session
            timestamps.
          </CardDescription>
        </div>
        {buckets.length > 0 && (
          <div className="flex items-center gap-3 text-xs text-muted-foreground">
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
            className="h-[250px] w-full aspect-auto"
            config={chartConfig}
          >
            <AreaChart
              accessibilityLayer
              data={buckets}
              margin={{ left: 0, right: 12, top: 8, bottom: 0 }}
            >
              <defs>
                <linearGradient id={cmdGrad} x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#e5e5e5" stopOpacity={0.22} />
                  <stop offset="65%" stopColor="#a3a3a3" stopOpacity={0.06} />
                  <stop offset="100%" stopColor="#737373" stopOpacity={0} />
                </linearGradient>
                <linearGradient id={clsGrad} x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#f59e0b" stopOpacity={0.18} />
                  <stop offset="100%" stopColor="#f59e0b" stopOpacity={0} />
                </linearGradient>
              </defs>
              <CartesianGrid
                className="stroke-white/[0.045]"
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
                type="monotone"
                dataKey="commands"
                stroke="#a3a3a3"
                strokeWidth={2}
                fill={`url(#${cmdGrad})`}
                dot={false}
                activeDot={{ r: 3.5, fill: "#fafafa", strokeWidth: 0 }}
              />
              <Area
                type="monotone"
                dataKey="classified"
                stroke="#f59e0b"
                strokeOpacity={0.85}
                strokeWidth={1.75}
                fill={`url(#${clsGrad})`}
                dot={false}
                activeDot={{ r: 3.5, fill: "#f59e0b", strokeWidth: 0 }}
              />
            </AreaChart>
          </ChartContainer>
        )}
      </CardContent>
    </Card>
  );
}
