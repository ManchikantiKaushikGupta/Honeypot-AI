"use client";

import { Moon, RefreshCw, Settings, Sun } from "lucide-react";
import { cn } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { Separator } from "@/components/ui/separator";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip";
import { AppBreadcrumbs } from "@/components/app-breadcrumbs";
import { CustomSidebarTrigger } from "@/components/custom-sidebar-trigger";
import { resolveActiveNavItem } from "@/components/app-shared";
import { useSoc } from "@/components/layout/soc-provider";
import { TIME_RANGE_OPTIONS, type TimeRangeValue } from "@/lib/utils/format";
import { IconSwap, ShimmerText } from "@/components/ui/transitions";

const TIME_RANGE_ROUTES = new Set(["/", "/overview", "/analytics", "/intelligence"]);

export function AppHeader({ pathname = "/overview" }: { pathname?: string }) {
  const activeItem = resolveActiveNavItem(pathname);
  const {
    connectionState,
    health,
    timeRange,
    setTimeRange,
    triggerRefresh,
    setSettingsOpen,
    theme,
    toggleTheme,
  } = useSoc();

  const showTimeRange = TIME_RANGE_ROUTES.has(pathname);
  const currentRangeLabel =
    TIME_RANGE_OPTIONS.find((opt) => opt.value === timeRange)?.label ??
    "All recorded";

  const statusMeta =
    connectionState === "online"
      ? {
          dot: "bg-emerald-500",
          text: "Backend Online",
          ring: "bg-white/[0.04] ring-1 ring-white/[0.06] text-foreground",
        }
      : connectionState === "degraded"
      ? {
          dot: "bg-amber-500",
          text: "LLM Fallback",
          ring: "bg-amber-500/10 ring-1 ring-amber-500/25 text-amber-300",
        }
      : connectionState === "offline"
      ? {
          dot: "bg-red-500",
          text: "Backend Offline",
          ring: "bg-red-500/10 ring-1 ring-red-500/25 text-red-300",
        }
      : {
          dot: "bg-neutral-400 animate-pulse",
          text: "Checking API",
          ring: "bg-white/[0.04] ring-1 ring-white/[0.06] text-muted-foreground",
        };

  return (
    <header
      className={cn(
        "sticky top-0 z-40 flex h-14 shrink-0 items-center justify-between gap-2 border-b border-black/[0.06] dark:border-white/[0.05] bg-background/85 px-4 backdrop-blur-md md:px-6"
      )}
    >
      <div className="flex min-w-0 items-center gap-3">
        <CustomSidebarTrigger />
        <Separator
          className="h-4 data-[orientation=vertical]:self-center"
          orientation="vertical"
        />
        <AppBreadcrumbs page={activeItem} />
      </div>

      <div className="flex items-center gap-2">
        {showTimeRange && (
          <Select
            value={timeRange}
            onValueChange={(value) => {
              if (value) setTimeRange(value as TimeRangeValue);
            }}
          >
            <SelectTrigger
              aria-label="Global time range"
              className="hidden h-7 w-36 border-0 bg-white/[0.04] ring-1 ring-white/[0.06] text-xs sm:flex"
              size="sm"
            >
              <SelectValue>{currentRangeLabel}</SelectValue>
            </SelectTrigger>
            <SelectContent align="end">
              {TIME_RANGE_OPTIONS.map((opt) => (
                <SelectItem key={opt.value} value={opt.value}>
                  {opt.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        )}

        <Tooltip>
          <TooltipTrigger
            render={
              <button
                type="button"
                onClick={() => setSettingsOpen(true)}
                className={cn(
                  "inline-flex h-7 items-center gap-2 rounded-lg px-2.5 text-xs font-medium transition-colors hover:bg-white/[0.08]",
                  statusMeta.ring
                )}
              />
            }
          >
            <span className={cn("size-1.5 rounded-full", statusMeta.dot)} />
            <span className="hidden md:inline">
              {connectionState === "checking" ? (
                <ShimmerText text={statusMeta.text} />
              ) : (
                statusMeta.text
              )}
            </span>
          </TooltipTrigger>
          <TooltipContent side="bottom">
            {health
              ? `FastAPI healthy · LLM: ${
                  health.llm_connected ? health.llm_model : "Offline (Fallback)"
                }`
              : "Click to inspect backend & LM Studio status"}
          </TooltipContent>
        </Tooltip>

        <Tooltip>
          <TooltipTrigger
            render={
              <Button
                aria-label="Refresh telemetry"
                size="icon-sm"
                variant="ghost"
                className="bg-white/[0.04] ring-1 ring-white/[0.06] hover:bg-white/[0.08]"
                onClick={triggerRefresh}
              />
            }
          >
            <RefreshCw className="size-3.5" />
          </TooltipTrigger>
          <TooltipContent side="bottom">Refresh telemetry</TooltipContent>
        </Tooltip>

        <Tooltip>
          <TooltipTrigger
            render={
              <Button
                aria-label="Toggle color theme"
                size="icon-sm"
                variant="ghost"
                className="bg-white/[0.04] ring-1 ring-white/[0.06] hover:bg-white/[0.08]"
                onClick={toggleTheme}
              />
            }
          >
            {
              <IconSwap
                state={theme === "dark" ? "a" : "b"}
                iconA={<Sun className="size-3.5" />}
                iconB={<Moon className="size-3.5" />}
              />
            }
          </TooltipTrigger>
          <TooltipContent side="bottom">
            Switch to {theme === "dark" ? "light" : "dark"} mode
          </TooltipContent>
        </Tooltip>

        <Tooltip>
          <TooltipTrigger
            render={
              <Button
                aria-label="Open settings"
                size="icon-sm"
                variant="ghost"
                className="bg-white/[0.04] ring-1 ring-white/[0.06] hover:bg-white/[0.08]"
                onClick={() => setSettingsOpen(true)}
              />
            }
          >
            <Settings className="size-3.5" />
          </TooltipTrigger>
          <TooltipContent side="bottom">
            Settings & LM Studio Model
          </TooltipContent>
        </Tooltip>
      </div>
    </header>
  );
}
