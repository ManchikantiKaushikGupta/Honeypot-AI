"use client";

import { useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  Brain,
  CornerDownLeft,
  Eraser,
  Loader2,
  Plus,
  RotateCcw,
  ShieldAlert,
  Terminal,
} from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import {
  CategoryBadge,
  HandlerBadge,
  MethodBadge,
} from "@/components/dashboard/severity-badge";
import { ConfirmDialog } from "@/components/dashboard/confirm-dialog";
import {
  ApiError,
  executeTerminalCommand,
  resetSession,
} from "@/lib/api";
import type { TerminalResponse } from "@/types/api";
import { ShimmerText } from "@/components/ui/transitions";
import { formatConfidence } from "@/lib/utils/format";

interface TerminalEntry {
  id: string;
  type: "banner" | "exchange" | "error";
  prompt?: string;
  command?: string;
  output: string;
  handledBy?: string;
  exitCode?: number;
  isInjection?: boolean;
  securityFlags?: string[];
  hasRag?: boolean;
  ragCount?: number;
  category?: string | null;
  categoryLabel?: string | null;
  confidence?: number | null;
  method?: string | null;
  timestamp?: string;
}

const DEFAULT_BANNER =
  "Welcome to Ubuntu 22.04.4 LTS (GNU/Linux 5.15.0-105-generic x86_64)\n" +
  " * Documentation:  https://help.ubuntu.com\n" +
  " * Management:     https://landscape.canonical.com\n" +
  " * Support:        https://ubuntu.com/pro\n\n" +
  "Simulated sandbox active — commands are evaluated strictly inside the deterministic VFS / LLM backend.";

function createSessionId(): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID().slice(0, 8);
  }
  return Math.random().toString(16).slice(2, 10);
}

export function InteractiveTerminal({
  initialSessionId,
  onCommandExecuted,
  compact = false,
}: {
  initialSessionId?: string;
  onCommandExecuted?: (response: TerminalResponse) => void;
  compact?: boolean;
}) {
  const [sessionId, setSessionId] = useState<string>(
    () => initialSessionId || createSessionId()
  );
  const [prompt, setPrompt] = useState<string>("admin@ubuntu:~$ ");
  const [user, setUser] = useState<string>("admin");
  const [hostname, setHostname] = useState<string>("ubuntu");
  const [cwd, setCwd] = useState<string>("/home/admin");
  const [input, setInput] = useState<string>("");
  const [submitting, setSubmitting] = useState<boolean>(false);
  const [history, setHistory] = useState<string[]>([]);
  const [historyIdx, setHistoryIdx] = useState<number>(-1);
  const [resetDialogOpen, setResetDialogOpen] = useState(false);
  const [resetting, setResetting] = useState(false);
  const [entries, setEntries] = useState<TerminalEntry[]>([
    { id: "banner-init", type: "banner", output: DEFAULT_BANNER },
  ]);

  const scrollRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (initialSessionId && initialSessionId !== sessionId) {
      setSessionId(initialSessionId);
      setEntries([
        {
          id: `switch-${Date.now()}`,
          type: "banner",
          output: `Attached interactive terminal to session '${initialSessionId}'. Commands executed here will append to this session's state.`,
        },
      ]);
    }
  }, [initialSessionId, sessionId]);

  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [entries]);

  const handleSubmit = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    const cmd = input.trim();
    if (!cmd || submitting) return;

    setInput("");
    setHistory((prev) => [cmd, ...prev.filter((c) => c !== cmd)].slice(0, 50));
    setHistoryIdx(-1);

    if (cmd === "clear") {
      setEntries([]);
      return;
    }

    const currentPrompt = prompt;
    setSubmitting(true);

    try {
      const data = await executeTerminalCommand({
        command: cmd,
        session_id: sessionId,
      });

      const ragDocs = data.security?.retrieved_knowledge;
      setSessionId(data.session_id);
      setPrompt(data.prompt || `${data.user}@${data.hostname}:${data.cwd}$ `);
      setUser(data.user);
      setHostname(data.hostname);
      setCwd(data.cwd);

      setEntries((prev) => [
        ...prev,
        {
          id: `${Date.now()}-${Math.random()}`,
          type: "exchange",
          prompt: currentPrompt,
          command: cmd,
          output: data.output,
          handledBy: data.handled_by,
          exitCode: data.exit_code,
          isInjection: Boolean(data.security?.is_injection),
          securityFlags: data.security?.flags ?? [],
          hasRag: Boolean(ragDocs && ragDocs.length > 0),
          ragCount: ragDocs?.length ?? 0,
          category: data.classification?.primary_category ?? null,
          categoryLabel: data.classification?.primary_label ?? null,
          confidence: data.classification?.confidence ?? null,
          method: data.classification?.classification_method ?? null,
          timestamp: data.timestamp,
        },
      ]);

      onCommandExecuted?.(data);
    } catch (err) {
      const detail =
        err instanceof ApiError
          ? err.detail
          : "Failed to reach honeypot backend (/api/v1/terminal/execute).";
      setEntries((prev) => [
        ...prev,
        {
          id: `err-${Date.now()}`,
          type: "error",
          prompt: currentPrompt,
          command: cmd,
          output: detail,
        },
      ]);
    } finally {
      setSubmitting(false);
      setTimeout(() => inputRef.current?.focus(), 20);
    }
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === "ArrowUp") {
      e.preventDefault();
      if (history.length === 0) return;
      const next = Math.min(historyIdx + 1, history.length - 1);
      setHistoryIdx(next);
      setInput(history[next] ?? "");
    } else if (e.key === "ArrowDown") {
      e.preventDefault();
      if (historyIdx <= 0) {
        setHistoryIdx(-1);
        setInput("");
      } else {
        const next = historyIdx - 1;
        setHistoryIdx(next);
        setInput(history[next] ?? "");
      }
    }
  };

  const handleNewSession = () => {
    const freshId = createSessionId();
    setSessionId(freshId);
    setPrompt("admin@ubuntu:~$ ");
    setUser("admin");
    setHostname("ubuntu");
    setCwd("/home/admin");
    setEntries([
      {
        id: `new-${Date.now()}`,
        type: "banner",
        output: `Started fresh simulated session '${freshId}'.\n${DEFAULT_BANNER}`,
      },
    ]);
  };

  const handleResetSession = async () => {
    setResetting(true);
    try {
      await resetSession(sessionId);
      setPrompt("admin@ubuntu:~$ ");
      setUser("admin");
      setHostname("ubuntu");
      setCwd("/home/admin");
      setEntries([
        {
          id: `reset-${Date.now()}`,
          type: "banner",
          output: `Session '${sessionId}' reset. Virtual filesystem and command history restored to initial Ubuntu state.`,
        },
      ]);
      setResetDialogOpen(false);
    } catch (err) {
      setEntries((prev) => [
        ...prev,
        {
          id: `reset-err-${Date.now()}`,
          type: "error",
          output:
            err instanceof ApiError
              ? `Reset failed: ${err.detail}`
              : "Could not reset session.",
        },
      ]);
      setResetDialogOpen(false);
    } finally {
      setResetting(false);
    }
  };

  return (
    <>
      <Card>
        <CardHeader className="flex flex-col gap-3 border-b border-white/[0.05] pb-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="space-y-1">
            <CardTitle className="flex items-center gap-2 text-sm font-medium">
              <Terminal className="size-4 text-muted-foreground" />
              Interactive Simulated Linux Terminal
            </CardTitle>
            <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
              <span>
                Session:{" "}
                <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px] text-foreground">
                  {sessionId}
                </code>
              </span>
              <span className="hidden sm:inline">·</span>
              <span className="font-mono text-[11px]">
                {user}@{hostname}:{cwd}
              </span>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            <Button
              type="button"
              size="sm"
              variant="outline"
              className="h-7 px-2.5 text-xs"
              onClick={handleNewSession}
            >
              <Plus className="mr-1 size-3.5" />
              New Session
            </Button>
            <Button
              type="button"
              size="sm"
              variant="outline"
              className="h-7 px-2.5 text-xs"
              onClick={() => setResetDialogOpen(true)}
            >
              <RotateCcw className="mr-1 size-3.5" />
              Reset
            </Button>
            <Button
              type="button"
              size="sm"
              variant="ghost"
              className="h-7 px-2 text-xs text-muted-foreground"
              onClick={() => setEntries([])}
            >
              <Eraser className="mr-1 size-3.5" />
              Clear
            </Button>
          </div>
        </CardHeader>

        <CardContent className="space-y-3 pt-4">
          {/* Scrollback Window */}
          <div
            ref={scrollRef}
            onClick={() => inputRef.current?.focus()}
            className={`w-full overflow-y-auto rounded-xl bg-[#0c0c0e] p-4 font-mono text-xs leading-relaxed text-neutral-200 ring-1 ring-white/[0.05] ${
              compact ? "h-[320px]" : "h-[430px]"
            }`}
          >
            {entries.length === 0 ? (
              <div className="text-neutral-500">
                Terminal cleared. Type a Linux command below (e.g.{" "}
                <span className="text-neutral-300">whoami</span>,{" "}
                <span className="text-neutral-300">ls -la</span>,{" "}
                <span className="text-neutral-300">cat /etc/passwd</span>).
              </div>
            ) : (
              <div className="space-y-3">
                {entries.map((entry) => {
                  if (entry.type === "banner") {
                    return (
                      <pre
                        key={entry.id}
                        className="whitespace-pre-wrap text-[11px] text-neutral-400"
                      >
                        {entry.output}
                      </pre>
                    );
                  }

                  if (entry.type === "error") {
                    return (
                      <div key={entry.id} className="space-y-1">
                        {entry.command && (
                          <div>
                            <span className="font-semibold text-neutral-100">
                              {entry.prompt}
                            </span>
                            <span className="text-neutral-100">
                              {entry.command}
                            </span>
                          </div>
                        )}
                        <div className="flex items-center gap-1.5 rounded-lg border border-red-500/30 bg-red-500/10 px-2.5 py-1.5 text-red-300">
                          <AlertTriangle className="size-3.5 shrink-0" />
                          <span>{entry.output}</span>
                        </div>
                      </div>
                    );
                  }

                  return (
                    <div key={entry.id} className="space-y-1.5">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="font-semibold text-emerald-400">
                          {entry.prompt}
                        </span>
                        <span className="text-neutral-50">{entry.command}</span>
                        <div className="ml-1 flex flex-wrap items-center gap-1">
                          <HandlerBadge handledBy={entry.handledBy} />
                          {entry.category && entry.category !== "unknown" && (
                            <CategoryBadge
                              category={entry.category}
                              label={entry.categoryLabel}
                            />
                          )}
                          {entry.confidence !== null &&
                            entry.confidence !== undefined &&
                            entry.category &&
                            entry.category !== "unknown" && (
                              <Badge
                                variant="outline"
                                className="rounded-md border-neutral-700 bg-neutral-900 px-1.5 py-0 font-mono text-[10px] text-neutral-300"
                              >
                                {formatConfidence(entry.confidence)}
                              </Badge>
                            )}
                          {entry.method && (
                            <MethodBadge method={entry.method} />
                          )}
                          {entry.hasRag && (
                            <Badge
                              variant="outline"
                              className="rounded-md border-amber-500/40 bg-amber-500/15 px-1.5 py-0 text-[10px] text-amber-300"
                            >
                              <Brain className="mr-1 size-2.5" />
                              RAG ({entry.ragCount})
                            </Badge>
                          )}
                          {entry.isInjection && (
                            <Badge
                              variant="outline"
                              className="rounded-md border-red-500/50 bg-red-500/20 px-1.5 py-0 text-[10px] font-semibold text-red-300"
                            >
                              <ShieldAlert className="mr-1 size-2.5" />
                              PROMPT INJECTION
                            </Badge>
                          )}
                        </div>
                      </div>

                      {entry.securityFlags && entry.securityFlags.length > 0 && (
                        <div className="flex flex-wrap items-center gap-1.5 text-[11px] text-amber-300">
                          <AlertTriangle className="size-3" />
                          <span>Security flags:</span>
                          {entry.securityFlags.map((flag, i) => (
                            <code
                              key={i}
                              className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px]"
                            >
                              {flag}
                            </code>
                          ))}
                        </div>
                      )}

                      {entry.output && (
                        <pre className="whitespace-pre-wrap break-words pl-0.5 text-neutral-300">
                          {entry.output}
                        </pre>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          {/* Command Input Bar */}
          <form onSubmit={handleSubmit} className="flex items-center gap-2">
            <div className="relative flex flex-1 items-center">
              <span className="pointer-events-none absolute left-3 font-mono text-xs font-semibold text-emerald-400">
                $
              </span>
              <Input
                ref={inputRef}
                value={input}
                onChange={(e) => setInput(e.target.value)}
                onKeyDown={handleKeyDown}
                disabled={submitting}
                placeholder="Enter simulated shell command (e.g. whoami, ls -la, cat /etc/shadow, sudo -l)..."
                className="h-9 pl-7 font-mono text-xs bg-background/80"
                autoComplete="off"
                spellCheck={false}
              />
            </div>
            <Button
              type="submit"
              size="sm"
              className="h-9 px-3.5"
              disabled={submitting || !input.trim()}
            >
              {submitting ? (
                <>
                  <Loader2 className="mr-1.5 size-3.5 animate-spin" />
                  <ShimmerText text="Running..." />
                </>
              ) : (
                <>
                  <span>Execute</span>
                  <CornerDownLeft className="ml-1.5 size-3.5" />
                </>
              )}
            </Button>
          </form>
        </CardContent>
      </Card>

      <ConfirmDialog
        open={resetDialogOpen}
        onOpenChange={setResetDialogOpen}
        title={`Reset Session '${sessionId}'?`}
        description="This clears the recorded command history in SQLite and restores the simulated virtual filesystem and working directory to default state for this session."
        confirmLabel="Reset Session"
        loading={resetting}
        onConfirm={handleResetSession}
      />
    </>
  );
}
