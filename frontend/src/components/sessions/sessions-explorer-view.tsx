"use client";

import { useCallback, useDeferredValue, useEffect, useMemo, useState } from "react";
import { useSearchParams } from "next/navigation";
import { Search, TerminalSquare } from "lucide-react";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import {
  EmptyState,
  ErrorBanner,
  SectionHeader,
  TableSkeleton,
} from "@/components/dashboard/state-panels";
import { SessionDetailView } from "@/components/sessions/session-detail-view";
import { ApiError, getCachedValue, listSessions } from "@/lib/api";
import type { SessionInfo } from "@/types/api";
import { useSoc } from "@/components/layout/soc-provider";
import { formatRelativeTime, formatTimestamp } from "@/lib/utils/format";
import { cn } from "@/lib/utils";

export function SessionsExplorerView() {
  const searchParams = useSearchParams();
  const querySession = searchParams.get("session");
  const { refreshToken } = useSoc();

  const initialSessions = getCachedValue<SessionInfo[]>("sessions:list");
  const [sessions, setSessions] = useState<SessionInfo[]>(
    () => initialSessions ?? []
  );
  const [selectedId, setSelectedId] = useState<string | null>(
    () => querySession || initialSessions?.[0]?.session_id || null
  );
  const [searchTerm, setSearchTerm] = useState("");
  const deferredSearchTerm = useDeferredValue(searchTerm);
  const [activityFilter, setActivityFilter] = useState<"all" | "active" | "empty">(
    "all"
  );
  const [loading, setLoading] = useState(() => !initialSessions);
  const [error, setError] = useState<string | null>(null);

  const fetchSessions = useCallback(async (signal?: AbortSignal, forceRefresh = false) => {
    setError(null);
    try {
      const list = await listSessions(signal, forceRefresh);
      setSessions(list);
      setSelectedId((current) => {
        if (querySession && list.some((s) => s.session_id === querySession)) {
          return querySession;
        }
        if (current && list.some((s) => s.session_id === current)) {
          return current;
        }
        return list[0]?.session_id ?? null;
      });
    } catch (err) {
      if (signal?.aborted) return;
      setError(
        err instanceof ApiError
          ? err.detail
          : "Failed to retrieve sessions from FastAPI backend."
      );
    } finally {
      if (!signal?.aborted) setLoading(false);
    }
  }, [querySession]);

  useEffect(() => {
    const controller = new AbortController();
    fetchSessions(controller.signal, refreshToken > 0);
    return () => controller.abort();
  }, [fetchSessions, refreshToken]);

  useEffect(() => {
    if (querySession) {
      setSelectedId(querySession);
    }
  }, [querySession]);

  const filteredSessions = useMemo(() => {
    const q = deferredSearchTerm.trim().toLowerCase();
    return sessions.filter((s) => {
      if (activityFilter === "active" && s.command_count === 0) return false;
      if (activityFilter === "empty" && s.command_count > 0) return false;
      if (!q) return true;
      return (
        s.session_id.toLowerCase().includes(q) ||
        s.user.toLowerCase().includes(q) ||
        s.hostname.toLowerCase().includes(q) ||
        s.cwd.toLowerCase().includes(q)
      );
    });
  }, [sessions, deferredSearchTerm, activityFilter]);

  const selectedSession = useMemo(
    () => sessions.find((s) => s.session_id === selectedId) ?? null,
    [sessions, selectedId]
  );

  return (
    <div className="space-y-5">
      <SectionHeader
        title="Session Explorer"
        description="Search recorded attacker sessions, inspect terminal transcripts, review MITRE ATT&CK evidence, and manage session lifecycles."
      />

      {error && (
        <ErrorBanner
          title="Could not load sessions"
          message={error}
          onRetry={() => fetchSessions()}
        />
      )}

      {/* Searchable, filterable sessions table */}
      <Card>
        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <CardTitle className="text-sm font-medium">
              Recorded Attacker Sessions ({filteredSessions.length})
            </CardTitle>
            <CardDescription className="text-xs">
              Select any row to open full command history, progression timeline,
              and interactive shell.
            </CardDescription>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative w-full sm:w-60">
              <Search className="pointer-events-none absolute top-2.5 left-2.5 size-3.5 text-muted-foreground" />
              <Input
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                placeholder="Search session, user, cwd..."
                className="h-8 pl-8 text-xs"
              />
            </div>
            <Select
              value={activityFilter}
              onValueChange={(val) => {
                if (val) setActivityFilter(val as "all" | "active" | "empty");
              }}
            >
              <SelectTrigger className="h-8 w-36 text-xs" size="sm">
                <SelectValue>
                  {activityFilter === "all"
                    ? "All Sessions"
                    : activityFilter === "active"
                      ? "With Commands"
                      : "Empty (0 cmds)"}
                </SelectValue>
              </SelectTrigger>
              <SelectContent align="end">
                <SelectItem value="all">All Sessions</SelectItem>
                <SelectItem value="active">With Commands</SelectItem>
                <SelectItem value="empty">Empty (0 cmds)</SelectItem>
              </SelectContent>
            </Select>
          </div>
        </CardHeader>
        <CardContent>
          {loading && sessions.length === 0 ? (
            <TableSkeleton rows={5} />
          ) : filteredSessions.length === 0 ? (
            <EmptyState
              icon={<TerminalSquare className="size-5" />}
              title="No matching sessions found"
              description={
                sessions.length === 0
                  ? "No sessions are stored in SQLite yet. Run commands in Live Monitoring to create one."
                  : "Adjust your search query or filter criteria."
              }
            />
          ) : (
            <div className="max-h-[300px] overflow-auto">
              <Table>
                <TableHeader>
                  <TableRow className="border-border/70 hover:bg-transparent">
                    <TableHead className="text-xs">Session ID</TableHead>
                    <TableHead className="text-xs">Created</TableHead>
                    <TableHead className="text-xs">Simulated User</TableHead>
                    <TableHead className="text-xs">Hostname</TableHead>
                    <TableHead className="text-xs">Working Directory</TableHead>
                    <TableHead className="text-right text-xs">
                      Commands
                    </TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {filteredSessions.map((s) => {
                    const isSelected = s.session_id === selectedId;
                    return (
                      <TableRow
                        key={s.session_id}
                        onClick={() => setSelectedId(s.session_id)}
                        className={cn(
                          "cursor-pointer border-border/60 transition-colors",
                          isSelected
                            ? "bg-primary/12 hover:bg-primary/15"
                            : "hover:bg-muted/35"
                        )}
                      >
                        <TableCell className="font-mono text-xs font-semibold text-primary">
                          {s.session_id}
                        </TableCell>
                        <TableCell className="whitespace-nowrap font-mono text-[11px] text-muted-foreground">
                          {formatTimestamp(s.created_at)}{" "}
                          <span className="opacity-70">
                            ({formatRelativeTime(s.created_at)})
                          </span>
                        </TableCell>
                        <TableCell className="font-mono text-xs">
                          {s.user}
                        </TableCell>
                        <TableCell className="font-mono text-xs text-muted-foreground">
                          {s.hostname}
                        </TableCell>
                        <TableCell className="max-w-[240px] truncate font-mono text-xs text-muted-foreground">
                          {s.cwd}
                        </TableCell>
                        <TableCell className="text-right">
                          <Badge
                            variant={s.command_count > 0 ? "secondary" : "outline"}
                            className="font-mono text-xs tabular-nums"
                          >
                            {s.command_count}
                          </Badge>
                        </TableCell>
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            </div>
          )}
        </CardContent>
      </Card>

      {/* Detailed investigation panel */}
      {selectedSession && (
        <SessionDetailView
          session={selectedSession}
          onSessionChanged={() => fetchSessions()}
        />
      )}
    </div>
  );
}
