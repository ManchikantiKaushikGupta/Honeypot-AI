"use client";

import { memo, useState } from "react";
import Link from "next/link";
import { Check, Copy, Filter, ShieldAlert } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import {
  EvidenceOriginBadge,
  ValidationBadge,
} from "@/components/dashboard/severity-badge";
import { EmptyState } from "@/components/dashboard/state-panels";
import { IconSwap } from "@/components/ui/transitions";
import type { IndicatorResponse } from "@/types/api";
import { formatConfidence, formatTimestamp } from "@/lib/utils/format";

export const IocTable = memo(function IocTable({
  indicators,
  showSessionColumn = true,
}: {
  indicators: IndicatorResponse[];
  showSessionColumn?: boolean;
}) {
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const handleCopy = async (key: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(null), 1500);
    } catch {
      // clipboard unavailable
    }
  };

  if (indicators.length === 0) {
    return (
      <EmptyState
        icon={<Filter className="size-5" />}
        title="No indicators match the current criteria"
        description="Observable IPs, URLs, domains, hashes, filenames, and attacker tools appear here when extracted from recorded commands."
      />
    );
  }

  return (
    <div className="space-y-3">
      <div className="flex items-center gap-2 rounded-xl border border-border/70 bg-muted/30 px-3 py-2 text-[11px] text-muted-foreground">
        <ShieldAlert className="size-3.5 shrink-0 text-sky-400" />
        <span>
          Validation reflects local offline syntax & IP scope classification
          only — indicators are not automatically rated malicious by external
          feeds.
        </span>
      </div>

      <div className="overflow-x-auto">
        <Table>
          <TableHeader>
            <TableRow className="border-border/70 hover:bg-transparent">
              <TableHead className="text-xs">Type</TableHead>
              <TableHead className="text-xs">Indicator Value</TableHead>
              <TableHead className="text-xs">Context</TableHead>
              <TableHead className="text-xs">Associated Command</TableHead>
              <TableHead className="text-xs">Validation</TableHead>
              <TableHead className="text-xs">Origin</TableHead>
              <TableHead className="text-xs">Confidence</TableHead>
              {showSessionColumn && (
                <TableHead className="text-xs">Session</TableHead>
              )}
              <TableHead className="text-right text-xs">Timestamp</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {indicators.map((ind, idx) => {
              const rowKey = `${ind.session_id || "s"}-${ind.type}-${ind.value}-${idx}`;
              return (
                <TableRow
                  key={rowKey}
                  className="border-border/60 hover:bg-muted/30"
                >
                  <TableCell>
                    <Badge
                      variant="outline"
                      className="font-mono text-[10px] uppercase"
                    >
                      {ind.hash_type ? `${ind.type}:${ind.hash_type}` : ind.type}
                    </Badge>
                  </TableCell>
                  <TableCell className="max-w-[240px]">
                    <div className="flex items-center gap-1.5">
                      <code
                        className="truncate font-mono text-xs font-medium text-foreground"
                        title={ind.value}
                      >
                        {ind.value}
                      </code>
                      <Button
                        type="button"
                        size="icon-sm"
                        variant="ghost"
                        className="size-6 shrink-0 text-muted-foreground hover:text-foreground"
                        onClick={() => handleCopy(rowKey, ind.value)}
                        aria-label="Copy indicator value"
                      >
                        <IconSwap
                          state={copiedKey === rowKey ? "b" : "a"}
                          iconA={<Copy className="size-3" />}
                          iconB={<Check className="size-3 text-emerald-400" />}
                        />
                      </Button>
                    </div>
                  </TableCell>
                  <TableCell className="text-xs text-muted-foreground">
                    {ind.context || "—"}
                    {ind.scope && (
                      <span className="ml-1.5 rounded bg-muted px-1 py-0.5 font-mono text-[10px]">
                        {ind.scope}
                      </span>
                    )}
                  </TableCell>
                  <TableCell className="max-w-[220px]">
                    <code
                      className="block truncate rounded bg-muted/60 px-1.5 py-0.5 font-mono text-[11px]"
                      title={ind.command}
                    >
                      {ind.command}
                    </code>
                  </TableCell>
                  <TableCell>
                    <ValidationBadge status={ind.validation_status} />
                  </TableCell>
                  <TableCell>
                    <EvidenceOriginBadge isInferred={Boolean(ind.is_inferred)} />
                  </TableCell>
                  <TableCell className="font-mono text-xs tabular-nums">
                    {formatConfidence(ind.confidence)}
                  </TableCell>
                  {showSessionColumn && (
                    <TableCell className="font-mono text-xs">
                      {ind.session_id ? (
                        <Link
                          href={`/sessions?session=${encodeURIComponent(
                            ind.session_id
                          )}`}
                          className="text-primary hover:underline"
                        >
                          {ind.session_id}
                        </Link>
                      ) : (
                        "—"
                      )}
                    </TableCell>
                  )}
                  <TableCell className="whitespace-nowrap text-right font-mono text-[11px] text-muted-foreground">
                    {formatTimestamp(ind.timestamp)}
                  </TableCell>
                </TableRow>
              );
            })}
          </TableBody>
        </Table>
      </div>
    </div>
  );
});
