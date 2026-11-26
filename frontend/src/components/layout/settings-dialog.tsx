"use client";

import { useEffect, useState } from "react";
import {
  Cpu,
  KeyRound,
  Loader2,
  RefreshCw,
  Server,
  ShieldCheck,
  AlertTriangle,
} from "lucide-react";
import { ShimmerText, SuccessCheck } from "@/components/ui/transitions";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Separator } from "@/components/ui/separator";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { listLLMModels, selectLLMModel, ApiError } from "@/lib/api";
import type { LLMModelChoice } from "@/types/api";
import { useSoc } from "@/components/layout/soc-provider";

export function SettingsDialog() {
  const {
    settingsOpen,
    setSettingsOpen,
    health,
    connectionState,
    authStatus,
    refreshHealth,
  } = useSoc();

  const [models, setModels] = useState<LLMModelChoice[]>([]);
  const [activeModel, setActiveModel] = useState<string>("");
  const [selectedModel, setSelectedModel] = useState<string>("");
  const [loadingModels, setLoadingModels] = useState(false);
  const [modelsError, setModelsError] = useState<string | null>(null);
  const [switching, setSwitching] = useState(false);
  const [switchFeedback, setSwitchFeedback] = useState<{
    type: "success" | "error";
    message: string;
  } | null>(null);

  const fetchModels = async () => {
    setLoadingModels(true);
    setModelsError(null);
    try {
      const data = await listLLMModels();
      setModels(data.models || []);
      setActiveModel(data.active_model || "");
      setSelectedModel(
        data.models.some((m) => m.id === data.active_model)
          ? data.active_model
          : data.models[0]?.id || ""
      );
    } catch (err) {
      setModels([]);
      if (err instanceof ApiError) {
        setModelsError(err.detail);
      } else {
        setModelsError("Unable to query LM Studio model catalog.");
      }
    } finally {
      setLoadingModels(false);
    }
  };

  useEffect(() => {
    if (settingsOpen) {
      setSwitchFeedback(null);
      fetchModels();
    }
  }, [settingsOpen]);

  const handleLoadModel = async () => {
    if (!selectedModel || selectedModel === activeModel) return;
    setSwitching(true);
    setSwitchFeedback(null);
    try {
      const res = await selectLLMModel(selectedModel);
      setActiveModel(res.active_model);
      setSwitchFeedback({
        type: "success",
        message: `Loaded and activated ${res.label || res.active_model}.`,
      });
      await refreshHealth();
      await fetchModels();
    } catch (err) {
      setSwitchFeedback({
        type: "error",
        message:
          err instanceof ApiError
            ? err.detail
            : "Failed to switch LM Studio model.",
      });
    } finally {
      setSwitching(false);
    }
  };

  return (
    <Sheet open={settingsOpen} onOpenChange={setSettingsOpen}>
      <SheetContent
        side="right"
        className="w-full sm:max-w-md overflow-y-auto border-l border-border bg-card p-0"
      >
        <SheetHeader className="border-b border-border px-5 py-4">
          <SheetTitle className="flex items-center gap-2 text-base">
            <Server className="size-4 text-primary" />
            Platform Settings & Runtime
          </SheetTitle>
          <SheetDescription>
            Manage local LM Studio shell fallback model and inspect backend
            connectivity.
          </SheetDescription>
        </SheetHeader>

        <div className="flex flex-col gap-5 p-5">
          {/* Runtime Health Summary */}
          <section className="space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-medium uppercase tracking-wider text-muted-foreground">
                Service Connectivity
              </h3>
              <Button
                size="sm"
                variant="ghost"
                className="h-7 px-2 text-xs"
                onClick={() => {
                  refreshHealth();
                  fetchModels();
                }}
              >
                <RefreshCw className="mr-1.5 size-3" />
                Recheck
              </Button>
            </div>
            <div className="space-y-2 rounded-xl border border-border bg-background/60 p-3.5 text-xs">
              <div className="flex items-center justify-between">
                <span className="text-muted-foreground">FastAPI Backend</span>
                <Badge
                  variant="outline"
                  className={
                    connectionState === "offline"
                      ? "border-red-500/40 bg-red-500/10 text-red-400"
                      : connectionState === "checking"
                        ? "border-border text-muted-foreground"
                        : "border-emerald-500/40 bg-emerald-500/10 text-emerald-400"
                  }
                >
                  {connectionState === "offline"
                    ? "Offline"
                    : connectionState === "checking"
                      ? "Checking"
                      : "Online"}
                </Badge>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-muted-foreground">LM Studio LLM</span>
                <Badge
                  variant="outline"
                  className={
                    health?.llm_connected
                      ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-400"
                      : "border-amber-500/40 bg-amber-500/10 text-amber-400"
                  }
                >
                  {health
                    ? health.llm_connected
                      ? "Connected"
                      : "Offline (Deterministic Fallback)"
                    : "Unavailable"}
                </Badge>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-muted-foreground">Active LLM Model</span>
                <span className="truncate font-mono text-[11px] text-foreground">
                  {health?.llm_model || "—"}
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-muted-foreground">
                  ChromaDB Knowledge
                </span>
                <span className="font-mono tabular-nums text-foreground">
                  {health ? `${health.long_term_memory_records} records` : "—"}
                </span>
              </div>
            </div>
          </section>

          <Separator />

          {/* LM Studio Model Switcher */}
          <section className="space-y-3">
            <div className="flex items-center gap-2">
              <Cpu className="size-4 text-primary" />
              <h3 className="text-xs font-medium uppercase tracking-wider text-muted-foreground">
                Shell Response Model (LM Studio)
              </h3>
            </div>
            <p className="text-xs leading-relaxed text-muted-foreground">
              Select an installed local Qwen model for commands handled by the
              LLM fallback. Changing models can take a few moments and persists
              until backend restart.
            </p>

            {loadingModels ? (
              <div className="flex items-center gap-2 rounded-xl border border-border bg-background/50 p-4 text-xs text-muted-foreground">
                <Loader2 className="size-4 animate-spin text-primary" />
                <ShimmerText text="Querying LM Studio model catalog..." />
              </div>
            ) : modelsError ? (
              <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-3.5 text-xs text-amber-300">
                <div className="flex items-start gap-2">
                  <AlertTriangle className="mt-0.5 size-4 shrink-0" />
                  <div className="space-y-1">
                    <p className="font-medium">Model switcher unavailable</p>
                    <p className="text-amber-200/80">{modelsError}</p>
                  </div>
                </div>
              </div>
            ) : models.length === 0 ? (
              <div className="rounded-xl border border-border bg-background/50 p-3.5 text-xs text-muted-foreground">
                No supported Qwen models (Qwen2.5 0.5B, Qwen3.5 9B, or Qwen3
                14B) were reported by LM Studio.
              </div>
            ) : (
              <div className="space-y-3">
                <Select
                  value={selectedModel}
                  onValueChange={(val) => {
                    if (val) setSelectedModel(val);
                  }}
                >
                  <SelectTrigger className="w-full">
                    <SelectValue placeholder="Choose a local LLM model" />
                  </SelectTrigger>
                  <SelectContent>
                    {models.map((model) => (
                      <SelectItem key={model.id} value={model.id}>
                        <span className="flex items-center gap-2">
                          <span>{model.label}</span>
                          {model.loaded_instances?.length > 0 && (
                            <span className="text-[10px] text-emerald-400">
                              (loaded)
                            </span>
                          )}
                        </span>
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>

                <Button
                  className="w-full"
                  disabled={
                    switching || !selectedModel || selectedModel === activeModel
                  }
                  onClick={handleLoadModel}
                >
                  {switching ? (
                    <>
                      <Loader2 className="mr-2 size-4 animate-spin" />
                      <ShimmerText text="Loading model in LM Studio..." />
                    </>
                  ) : selectedModel === activeModel ? (
                    "Currently Active Model"
                  ) : (
                    "Load and Activate Model"
                  )}
                </Button>
              </div>
            )}

            {switchFeedback && (
              <div
                className={
                  switchFeedback.type === "success"
                      ? "t-content-reveal flex items-start gap-2 rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs text-emerald-300"
                      : "t-content-reveal flex items-start gap-2 rounded-xl border border-red-500/30 bg-red-500/10 p-3 text-xs text-red-300"
                }
              >
                {switchFeedback.type === "success" ? (
                  <SuccessCheck
                    triggerKey={switchFeedback.message}
                    className="mt-0.5 shrink-0 text-emerald-400"
                  />
                ) : (
                  <AlertTriangle className="mt-0.5 size-4 shrink-0" />
                )}
                <span>{switchFeedback.message}</span>
              </div>
            )}
          </section>

          <Separator />

          {/* API Authentication Architecture */}
          <section className="space-y-2.5">
            <div className="flex items-center gap-2">
              <KeyRound className="size-4 text-primary" />
              <h3 className="text-xs font-medium uppercase tracking-wider text-muted-foreground">
                API Proxy & Authentication
              </h3>
            </div>
            <div className="space-y-2 rounded-xl border border-border bg-background/60 p-3.5 text-xs">
              <div className="flex items-center justify-between">
                <span className="text-muted-foreground">BFF Server Proxy</span>
                <span className="flex items-center gap-1 font-medium text-emerald-400">
                  <ShieldCheck className="size-3.5" />
                  Active (/api/proxy)
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-muted-foreground">
                  Server Admin API Key
                </span>
                <Badge variant="outline" className="text-[11px]">
                  {authStatus?.adminKeyConfigured
                    ? "Configured (Server-only)"
                    : "Not Set (Open Dev Mode)"}
                </Badge>
              </div>
              <p className="pt-1 text-[11px] leading-relaxed text-muted-foreground">
                Protected FastAPI endpoints receive{" "}
                <code className="rounded bg-muted px-1 py-0.5 font-mono text-[10px]">
                  X-API-Key
                </code>{" "}
                exclusively from the Next.js server environment. No secrets are
                exposed to browser JavaScript.
              </p>
            </div>
          </section>
        </div>
      </SheetContent>
    </Sheet>
  );
}
