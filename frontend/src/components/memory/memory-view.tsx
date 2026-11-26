"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Brain,
  Database,
  Loader2,
  Plus,
  Search,
  Sparkles,
  AlertTriangle,
} from "lucide-react";
import { ShimmerText, SuccessCheck } from "@/components/ui/transitions";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Button } from "@/components/ui/button";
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
  EmptyState,
  ErrorBanner,
  SectionHeader,
  TableSkeleton,
} from "@/components/dashboard/state-panels";
import {
  addKnowledge,
  ApiError,
  listKnowledge,
  retrieveKnowledge,
} from "@/lib/api";
import type {
  KnowledgeItemResponse,
  RetrieveResponse,
} from "@/types/api";
import { useSoc } from "@/components/layout/soc-provider";
import { cn } from "@/lib/utils";

export function MemoryView() {
  const { refreshToken, refreshHealth } = useSoc();

  // Stored knowledge
  const [records, setRecords] = useState<KnowledgeItemResponse[]>([]);
  const [loadingRecords, setLoadingRecords] = useState(true);
  const [recordsError, setRecordsError] = useState<string | null>(null);
  const [filterQuery, setFilterQuery] = useState("");

  // Semantic search (POST /memory/retrieve)
  const [searchQuery, setSearchQuery] = useState("");
  const [topK, setTopK] = useState("5");
  const [threshold, setThreshold] = useState("");
  const [searching, setSearching] = useState(false);
  const [searchError, setSearchError] = useState<string | null>(null);
  const [retrievalResult, setRetrievalResult] =
    useState<RetrieveResponse | null>(null);
  const [showPromptContext, setShowPromptContext] = useState(false);

  // Add curated knowledge form (POST /memory/knowledge)
  const [docId, setDocId] = useState("");
  const [documentText, setDocumentText] = useState("");
  const [metaCategory, setMetaCategory] = useState("reconnaissance");
  const [metaTechnique, setMetaTechnique] = useState("");
  const [metaThreatLevel, setMetaThreatLevel] = useState("MEDIUM");
  const [submitting, setSubmitting] = useState(false);
  const [formFeedback, setFormFeedback] = useState<{
    type: "success" | "error";
    text: string;
  } | null>(null);
  const [fieldError, setFieldError] = useState<"id" | "doc" | null>(null);
  const idInputRef = useRef<HTMLInputElement>(null);
  const docInputRef = useRef<HTMLTextAreaElement>(null);

  const triggerShake = (which: "id" | "doc") => {
    setFieldError(which);
    const el = which === "id" ? idInputRef.current : docInputRef.current;
    if (!el) return;
    el.classList.remove("is-shaking");
    void el.offsetWidth;
    el.classList.add("is-shaking");
  };

  const fetchKnowledge = useCallback(async (signal?: AbortSignal) => {
    setRecordsError(null);
    try {
      const list = await listKnowledge(100, signal);
      setRecords(list);
    } catch (err) {
      if (signal?.aborted) return;
      setRecordsError(
        err instanceof ApiError
          ? err.detail
          : "Failed to load ChromaDB knowledge records from FastAPI."
      );
    } finally {
      if (!signal?.aborted) setLoadingRecords(false);
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    setLoadingRecords(true);
    fetchKnowledge(controller.signal);
    return () => controller.abort();
  }, [fetchKnowledge, refreshToken]);

  const handleSemanticSearch = async (e: React.FormEvent) => {
    e.preventDefault();
    const q = searchQuery.trim();
    if (!q) return;

    setSearching(true);
    setSearchError(null);
    try {
      const parsedThreshold = threshold.trim()
        ? Number.parseFloat(threshold.trim())
        : undefined;
      const res = await retrieveKnowledge({
        query: q,
        top_k: Number.parseInt(topK, 10) || 5,
        score_threshold:
          parsedThreshold !== undefined && !Number.isNaN(parsedThreshold)
            ? parsedThreshold
            : undefined,
      });
      setRetrievalResult(res);
    } catch (err) {
      setSearchError(
        err instanceof ApiError
          ? err.detail
          : "Semantic retrieval request failed."
      );
    } finally {
      setSearching(false);
    }
  };

  const handleAddKnowledge = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormFeedback(null);
    setFieldError(null);

    const cleanId = docId.trim();
    const cleanDoc = documentText.trim();

    if (!cleanId) {
      triggerShake("id");
      setFormFeedback({
        type: "error",
        text: "Knowledge ID is required (e.g. ATTACK-CUSTOM-001).",
      });
      return;
    }
    if (!/^[A-Za-z0-9._:-]+$/.test(cleanId)) {
      triggerShake("id");
      setFormFeedback({
        type: "error",
        text: "Knowledge ID may only contain letters, numbers, dashes, underscores, dots, or colons.",
      });
      return;
    }
    if (cleanDoc.length < 15) {
      triggerShake("doc");
      setFormFeedback({
        type: "error",
        text: "Document content must be at least 15 characters to provide useful semantic context.",
      });
      return;
    }

    setSubmitting(true);
    try {
      const metadata: Record<string, string> = {
        category: metaCategory,
        threat_level: metaThreatLevel,
        source: "analyst_curated",
      };
      if (metaTechnique.trim()) {
        metadata.technique_id = metaTechnique.trim().toUpperCase();
      }

      const saved = await addKnowledge({
        id: cleanId,
        document: cleanDoc,
        metadata,
      });

      setFormFeedback({
        type: "success",
        text: `Stored curated knowledge record '${saved.id}' in ChromaDB long-term memory.`,
      });
      setDocId("");
      setDocumentText("");
      setMetaTechnique("");
      await fetchKnowledge();
      refreshHealth();
    } catch (err) {
      setFormFeedback({
        type: "error",
        text:
          err instanceof ApiError
            ? err.detail
            : "Failed to persist knowledge record.",
      });
    } finally {
      setSubmitting(false);
    }
  };

  const filteredRecords = useMemo(() => {
    const q = filterQuery.trim().toLowerCase();
    if (!q) return records;
    return records.filter((r) => {
      const metaText = JSON.stringify(r.metadata || {}).toLowerCase();
      return (
        r.id.toLowerCase().includes(q) ||
        r.document.toLowerCase().includes(q) ||
        metaText.includes(q)
      );
    });
  }, [records, filterQuery]);

  return (
    <div className="space-y-5">
      <SectionHeader
        title="Long-Term Memory & RAG"
        description="Explore ChromaDB curated threat intelligence, test semantic vector retrieval, and ingest analyst-curated deception knowledge via FastAPI."
      />

      {recordsError && (
        <ErrorBanner
          title="ChromaDB Knowledge API Error"
          message={recordsError}
          onRetry={() => fetchKnowledge()}
        />
      )}

      {/* Top Row: Semantic Search + Add Curated Knowledge */}
      <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
        {/* Semantic Search */}
        <Card className="xl:col-span-7">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-sm font-semibold">
              <Sparkles className="size-4 text-primary" />
              Semantic RAG Retrieval Search
            </CardTitle>
            <CardDescription className="text-xs">
              Query embedded historical attack patterns via{" "}
              <code className="font-mono text-[11px]">
                POST /memory/retrieve
              </code>{" "}
              using an attacker command, technique, or threat description.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <form onSubmit={handleSemanticSearch} className="space-y-3">
              <div className="flex flex-col gap-2 sm:flex-row">
                <div className="relative flex-1">
                  <Search className="pointer-events-none absolute top-2.5 left-3 size-4 text-muted-foreground" />
                  <Input
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    placeholder="e.g. cat /etc/shadow, SUID privilege escalation, curl payload staging..."
                    className="h-9 pl-9 text-xs"
                  />
                </div>
                <Button
                  type="submit"
                  size="sm"
                  className="h-9 shrink-0 px-4"
                  disabled={searching || !searchQuery.trim()}
                >
                  {searching ? (
                    <>
                      <Loader2 className="mr-1.5 size-3.5 animate-spin" />
                      <ShimmerText text="Searching..." />
                    </>
                  ) : (
                    <>
                      <Search className="mr-1.5 size-3.5" />
                      Retrieve
                    </>
                  )}
                </Button>
              </div>

              <div className="flex flex-wrap items-center gap-3 text-xs">
                <div className="flex items-center gap-2">
                  <span className="text-muted-foreground">Top K:</span>
                  <Select value={topK} onValueChange={(v) => v && setTopK(v)}>
                    <SelectTrigger className="h-7 w-20 text-xs" size="sm">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {["1", "3", "5", "8", "10"].map((k) => (
                        <SelectItem key={k} value={k}>
                          {k}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>

                <div className="flex items-center gap-2">
                  <span className="text-muted-foreground">
                    Max Distance (optional):
                  </span>
                  <Input
                    type="number"
                    step="0.1"
                    min="0"
                    max="2"
                    value={threshold}
                    onChange={(e) => setThreshold(e.target.value)}
                    placeholder="Default (1.0)"
                    className="h-7 w-28 font-mono text-xs"
                  />
                </div>
              </div>
            </form>

            {searchError && (
              <div className="flex items-center gap-2 rounded-xl border border-red-500/35 bg-red-500/10 p-3 text-xs text-red-300">
                <AlertTriangle className="size-4 shrink-0" />
                <span>{searchError}</span>
              </div>
            )}

            {retrievalResult ? (
              <div className="space-y-3">
                <div className="flex items-center justify-between text-xs">
                  <span className="text-muted-foreground">
                    Retrieved{" "}
                    <span className="font-semibold text-foreground">
                      {retrievalResult.matches.length}
                    </span>{" "}
                    relevant record{retrievalResult.matches.length === 1 ? "" : "s"}
                  </span>
                  {retrievalResult.formatted_context && (
                    <Button
                      type="button"
                      size="sm"
                      variant="ghost"
                      className="h-7 px-2 text-xs"
                      onClick={() => setShowPromptContext((v) => !v)}
                    >
                      {showPromptContext
                        ? "Hide Prompt Context"
                        : "Show RAG Prompt Context"}
                    </Button>
                  )}
                </div>

                {showPromptContext && retrievalResult.formatted_context && (
                  <pre className="max-h-48 overflow-auto whitespace-pre-wrap rounded-xl border border-border bg-[#0d0d0d] p-3 font-mono text-[11px] text-neutral-300">
                    {retrievalResult.formatted_context}
                  </pre>
                )}

                {retrievalResult.matches.length === 0 ? (
                  <EmptyState
                    icon={<Brain className="size-5" />}
                    title="No semantically close documents found"
                    description="Try broadening your query or increasing the distance threshold."
                    className="py-8"
                  />
                ) : (
                  <div className="space-y-2.5">
                    {retrievalResult.matches.map((m) => {
                      const simPct = Math.round(
                        Math.max(0, Math.min(1, m.similarity_score)) * 100
                      );
                      return (
                        <div
                          key={m.id}
                          className="rounded-xl glass-tile p-3.5 space-y-2 text-xs"
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <code className="font-mono font-semibold text-primary">
                              {m.id}
                            </code>
                            <div className="flex items-center gap-2 font-mono text-[11px]">
                              <Badge
                                variant="outline"
                                className="border-emerald-500/35 bg-emerald-500/12 text-emerald-300"
                              >
                                Similarity: {simPct}%
                              </Badge>
                              <span className="text-muted-foreground">
                                dist: {m.distance.toFixed(3)}
                              </span>
                            </div>
                          </div>
                          <p className="leading-relaxed text-foreground/90">
                            {m.document}
                          </p>
                          {Object.keys(m.metadata || {}).length > 0 && (
                            <div className="flex flex-wrap gap-1.5 pt-1">
                              {Object.entries(m.metadata).map(([k, v]) => (
                                <Badge
                                  key={k}
                                  variant="secondary"
                                  className="font-mono text-[10px]"
                                >
                                  {k}: {String(v)}
                                </Badge>
                              ))}
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            ) : (
              <div className="rounded-xl border border-dashed border-border p-4 text-xs text-muted-foreground">
                Quick queries:{" "}
                {[
                  "sudo -l privilege escalation",
                  "curl payload download to /tmp",
                  "cat /etc/shadow credential dumping",
                ].map((sample, idx) => (
                  <button
                    key={sample}
                    type="button"
                    onClick={() => setSearchQuery(sample)}
                    className="mr-2 font-mono text-primary hover:underline"
                  >
                    {idx > 0 ? "· " : ""}
                    {sample}
                  </button>
                ))}
              </div>
            )}
          </CardContent>
        </Card>

        {/* Add Curated Knowledge Form */}
        <Card className="xl:col-span-5">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-sm font-semibold">
              <Plus className="size-4 text-primary" />
              Add Curated Intelligence
            </CardTitle>
            <CardDescription className="text-xs">
              Ingest structured attack patterns or deception guidance into
              ChromaDB via{" "}
              <code className="font-mono text-[11px]">
                POST /memory/knowledge
              </code>
              .
            </CardDescription>
          </CardHeader>
          <CardContent>
                <form onSubmit={handleAddKnowledge} noValidate className="space-y-3.5 text-xs">
                  <div className={cn("t-input-wrap space-y-1.5", fieldError === "id" && "is-error")}>
                    <label className="font-medium text-foreground" htmlFor="kb-id">
                      Knowledge ID
                    </label>
                    <Input
                      ref={idInputRef}
                      id="kb-id"
                      value={docId}
                      onChange={(e) => {
                        setDocId(e.target.value);
                        if (fieldError === "id") setFieldError(null);
                      }}
                      placeholder="e.g. ATTACK-CUSTOM-001"
                      className={cn(
                        "t-input h-9 font-mono text-xs",
                        fieldError === "id" && "is-error border-red-500/60"
                      )}
                      required
                    />
                  </div>

                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                    <div className="space-y-1.5">
                      <label className="font-medium text-foreground">Category</label>
                      <Select
                        value={metaCategory}
                        onValueChange={(v) => v && setMetaCategory(v)}
                      >
                        <SelectTrigger className="h-8 w-full text-xs" size="sm">
                          <SelectValue>{metaCategory.replace(/_/g, " ")}</SelectValue>
                        </SelectTrigger>
                        <SelectContent>
                          {[
                            "reconnaissance",
                            "enumeration",
                            "credential_access",
                            "privilege_escalation",
                            "payload_delivery",
                            "execution",
                            "persistence",
                            "defense_evasion",
                            "lateral_movement",
                            "exfiltration",
                            "prompt_injection",
                          ].map((cat) => (
                            <SelectItem key={cat} value={cat}>
                              {cat.replace(/_/g, " ")}
                            </SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    </div>

                    <div className="space-y-1.5">
                      <label className="font-medium text-foreground">
                        Threat Level
                      </label>
                      <Select
                        value={metaThreatLevel}
                        onValueChange={(v) => v && setMetaThreatLevel(v)}
                      >
                        <SelectTrigger className="h-8 w-full text-xs" size="sm">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          {["LOW", "MEDIUM", "HIGH", "CRITICAL"].map((lvl) => (
                            <SelectItem key={lvl} value={lvl}>
                              {lvl}
                            </SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    </div>

                    <div className="space-y-1.5">
                      <label
                        className="font-medium text-foreground"
                        htmlFor="kb-tech"
                      >
                        MITRE ID (opt)
                      </label>
                      <Input
                        id="kb-tech"
                        value={metaTechnique}
                        onChange={(e) => setMetaTechnique(e.target.value)}
                        placeholder="T1548.003"
                        className="h-8 font-mono text-xs"
                      />
                    </div>
                  </div>

                    <div className={cn("t-input-wrap space-y-1.5", fieldError === "doc" && "is-error")}>
                      <label className="font-medium text-foreground" htmlFor="kb-doc">
                        Curated Intelligence Content
                      </label>
                      <textarea
                        ref={docInputRef}
                        id="kb-doc"
                        value={documentText}
                        onChange={(e) => {
                          setDocumentText(e.target.value);
                          if (fieldError === "doc") setFieldError(null);
                        }}
                        rows={4}
                        placeholder="Describe the attack pattern, observed command sequence, MITRE context, or recommended deception response strategy..."
                        className={cn(
                          "t-input w-full rounded-lg border border-input bg-background/80 px-3 py-2 text-xs text-foreground placeholder:text-muted-foreground focus-visible:border-ring focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/40",
                          fieldError === "doc" && "is-error border-red-500/60"
                        )}
                        required
                      />
                    </div>

                    {formFeedback && (
                      <div
                        className={cn(
                          "t-content-reveal flex items-start gap-2 rounded-xl border p-3 text-xs",
                          formFeedback.type === "success"
                            ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
                            : "border-red-500/35 bg-red-500/10 text-red-300"
                        )}
                      >
                        {formFeedback.type === "success" ? (
                    <SuccessCheck
                      triggerKey={formFeedback.text}
                      className="mt-0.5 shrink-0 text-emerald-400"
                    />
                        ) : (
                          <AlertTriangle className="mt-0.5 size-4 shrink-0" />
                        )}
                        <span>{formFeedback.text}</span>
                      </div>
                    )}

                    <Button
                      type="submit"
                      className="w-full"
                      size="sm"
                      disabled={submitting}
                    >
                      {submitting ? (
                        <>
                          <Loader2 className="mr-1.5 size-3.5 animate-spin" />
                          <ShimmerText text="Saving to ChromaDB..." />
                        </>
                      ) : (
                        <>
                          <Database className="mr-1.5 size-3.5" />
                          Persist Curated Record
                        </>
                      )}
                    </Button>
                </form>
              </CardContent>
            </Card>
          </div>

          {/* Stored Knowledge Explorer */}
          <Card>
            <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
              <div>
                <CardTitle className="flex items-center gap-2 text-sm font-semibold">
                  <Database className="size-4 text-primary" />
                  ChromaDB Knowledge Explorer ({filteredRecords.length})
                </CardTitle>
                <CardDescription className="text-xs">
                  Curated MITRE seed intelligence and validated session patterns
                  stored in long-term vector memory.
                </CardDescription>
              </div>
              <div className="relative w-full sm:w-64">
                <Search className="pointer-events-none absolute top-2.5 left-2.5 size-3.5 text-muted-foreground" />
                <Input
                  value={filterQuery}
                  onChange={(e) => setFilterQuery(e.target.value)}
                  placeholder="Filter ID, content, metadata..."
                  className="h-8 pl-8 text-xs"
                />
              </div>
            </CardHeader>
            <CardContent>
              {loadingRecords && records.length === 0 ? (
                <TableSkeleton rows={5} />
              ) : filteredRecords.length === 0 ? (
                <EmptyState
                  icon={<Brain className="size-5" />}
                  title="No knowledge records found"
                  description={
                    records.length === 0
                      ? "ChromaDB currently holds no records. Seed knowledge or add a curated record above."
                      : "No stored records match your filter text."
                  }
                />
              ) : (
                <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                  {filteredRecords.map((rec) => {
                    const metaEntries = Object.entries(rec.metadata || {});
                    return (
                      <div
                        key={rec.id}
                        className="flex flex-col justify-between rounded-xl glass-tile p-4 transition-colors hover:bg-white/[0.045]"
                      >
                        <div className="space-y-2">
                          <div className="flex items-center justify-between gap-2">
                            <code className="font-mono text-xs font-semibold text-primary">
                              {rec.id}
                            </code>
                            {rec.metadata?.technique_id ? (
                              <Badge
                                variant="outline"
                                className="border-primary/35 bg-primary/10 font-mono text-[10px] text-primary"
                              >
                                {String(rec.metadata.technique_id)}
                              </Badge>
                            ) : null}
                          </div>
                          <p className="text-xs leading-relaxed text-foreground/90">
                            {rec.document}
                          </p>
                        </div>

                        {metaEntries.length > 0 && (
                          <div className="mt-3 flex flex-wrap gap-1.5 border-t border-border/60 pt-2.5">
                            {metaEntries.map(([k, v]) => (
                              <Badge
                                key={k}
                                variant="secondary"
                                className="max-w-full truncate font-mono text-[10px]"
                              >
                                {k}: {String(v)}
                              </Badge>
                            ))}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </CardContent>
          </Card>
      </div>
      );
}
