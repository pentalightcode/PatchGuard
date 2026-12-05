"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  GitBranch,
  Lock,
  RefreshCw,
  Shield,
  Sparkles,
} from "lucide-react";
import type {
  AgentId,
  AgentTraceStep,
  CollectRequest,
  DemoScenario,
  FullAuditSnapshot,
  Severity,
  StaticFinding,
  TriageResult,
} from "@/types/audit";
import {
  PipelineApiError,
  runAuditPipeline,
  type ExecutionMode,
  type FallbackReason,
} from "@/components/lib/auditOrchestrator";
import { AuditInputPanel } from "@/components/AuditInputPanel";
import { PipelineTracePanel, type UiApiError } from "@/components/PipelineTracePanel";
import { PostureOverview } from "@/components/PostureOverview";
import { ResultsDashboard, type ResultTab } from "@/components/ResultsDashboard";

interface HealthPayload {
  ok: boolean;
  service: string;
  groqConfigured: boolean;
  githubTokenConfigured: boolean;
  models: string[];
  timestamp: string;
}

type HealthState =
  | { status: "loading" }
  | { status: "ready"; data: HealthPayload }
  | { status: "offline"; message: string };

export function PatchGuardWorkbench() {
  const [isRunning, setIsRunning] = useState(false);
  const [forceFallback, setForceFallback] = useState(false);
  const [activeDemoId, setActiveDemoId] = useState<string | null>(null);
  const [activeStage, setActiveStage] = useState<AgentId | null>(null);
  const [traces, setTraces] = useState<AgentTraceStep[]>([]);
  const [executionMode, setExecutionMode] = useState<ExecutionMode | null>(null);
  const [fallbackReason, setFallbackReason] = useState<FallbackReason>(null);
  const [fallbackDetail, setFallbackDetail] = useState<string | null>(null);
  const [partialTriage, setPartialTriage] = useState<Omit<TriageResult, "trace"> | null>(null);
  const [staticFindings, setStaticFindings] = useState<StaticFinding[]>([]);
  const [snapshot, setSnapshot] = useState<FullAuditSnapshot | null>(null);
  const [activeResultTab, setActiveResultTab] = useState<ResultTab>("verified");
  const [apiError, setApiError] = useState<UiApiError | null>(null);
  const [retryCountdown, setRetryCountdown] = useState(0);
  const [severityFilter, setSeverityFilter] = useState<Severity | "all">("all");
  const [health, setHealth] = useState<HealthState>({ status: "loading" });

  const abortRef = useRef<AbortController | null>(null);
  const lastRunRef = useRef<{ request: CollectRequest; demoId: string | null } | null>(null);

  const fetchHealth = useCallback(async (signal?: AbortSignal): Promise<HealthState> => {
    try {
      const res = await fetch("/api/health", { cache: "no-store", signal });
      if (!res.ok) {
        return { status: "offline", message: `HTTP ${res.status}` };
      }
      const data = (await res.json()) as HealthPayload;
      return { status: "ready", data };
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") {
        return { status: "loading" };
      }
      return { status: "offline", message: "Unreachable" };
    }
  }, []);

  const handleRefreshHealth = useCallback(() => {
    setHealth({ status: "loading" });
    void fetchHealth().then((nextState) => {
      setHealth(nextState);
    });
  }, [fetchHealth]);

  useEffect(() => {
    const controller = new AbortController();
    let active = true;
    void fetchHealth(controller.signal).then((nextState) => {
      if (active && !controller.signal.aborted) {
        setHealth(nextState);
      }
    });
    return () => {
      active = false;
      controller.abort();
    };
  }, [fetchHealth]);

  useEffect(() => {
    if (retryCountdown <= 0) return;
    const timer = setInterval(() => {
      setRetryCountdown((prev) => (prev <= 1 ? 0 : prev - 1));
    }, 1000);
    return () => clearInterval(timer);
  }, [retryCountdown]);

  const executeAudit = async (
    request: CollectRequest,
    demoId: string | null,
    overrideForceFallback?: boolean
  ) => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    lastRunRef.current = { request, demoId };

    const useFallback = overrideForceFallback ?? forceFallback;

    setIsRunning(true);
    setActiveDemoId(demoId);
    setActiveStage("collector");
    setTraces([]);
    setExecutionMode(null);
    setFallbackReason(null);
    setFallbackDetail(null);
    setPartialTriage(null);
    setStaticFindings([]);
    setSnapshot(null);
    setActiveResultTab("verified");
    setApiError(null);
    setRetryCountdown(0);
    setSeverityFilter("all");

    try {
      const outcome = await runAuditPipeline(
        request,
        {
          onStageStart: (stage) => {
            setActiveStage(stage);
          },
          onTrace: (trace, mode) => {
            setTraces((prev) => [...prev, trace]);
            setExecutionMode(mode);
          },
          onFallbackTriggered: (reason, detail) => {
            setFallbackReason(reason);
            setFallbackDetail(detail);
          },
          onCollectComplete: (collect) => {
            setStaticFindings(collect.staticFindings);
          },
          onPartialTriage: (triage) => {
            setPartialTriage(triage);
          },
        },
        {
          forceFallback: useFallback,
          signal: controller.signal,
        }
      );

      setSnapshot(outcome.snapshot);
      setStaticFindings(outcome.staticFindings);
      setExecutionMode(outcome.mode);
      setFallbackReason(outcome.fallbackReason);
      setFallbackDetail(outcome.fallbackDetail ?? null);
      setActiveStage(null);
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") {
        setApiError({ message: "Audit aborted by operator." });
      } else if (err instanceof PipelineApiError) {
        setApiError({
          message: err.message,
          status: err.status,
          kind: err.kind,
          stage: err.stage,
          endpoint: err.endpoint,
          retryAfterSeconds: err.retryAfterSeconds,
        });
        if (err.kind === "rate-limit") {
          setRetryCountdown(err.retryAfterSeconds ?? 60);
        }
      } else {
        setApiError({
          message:
            err instanceof Error ? err.message : "Unexpected error while running audit pipeline.",
        });
      }
      setActiveStage(null);
    } finally {
      setIsRunning(false);
    }
  };

  const handleCancel = () => {
    abortRef.current?.abort();
  };

  const handleRetry = () => {
    if (!lastRunRef.current) return;
    void executeAudit(lastRunRef.current.request, lastRunRef.current.demoId);
  };

  const handleRetryLive = () => {
    setForceFallback(false);
    if (!lastRunRef.current) return;
    void executeAudit(lastRunRef.current.request, lastRunRef.current.demoId, false);
  };

  const handleSelectDemo = (scenario: DemoScenario) => {
    void executeAudit(
      {
        mode: "snippet",
        projectName: scenario.repoName,
        files: scenario.files,
      },
      scenario.id
    );
  };

  const handleLaunchAudit = (request: CollectRequest) => {
    void executeAudit(request, null);
  };

  const openResultsTab = (tab: ResultTab) => {
    setActiveResultTab(tab);
    document.getElementById("results-dashboard")?.scrollIntoView({
      behavior: "smooth",
      block: "start",
    });
  };

  const handleSelectSeverityFilter = (sev: Severity | "all") => {
    setSeverityFilter(sev);
    setActiveResultTab("verified");
  };

  const showTracePanel = isRunning || traces.length > 0 || apiError !== null;

  return (
    <div className="min-h-screen bg-secops-grid">
      {/* Top SecOps Console Header */}
      <header className="sticky top-0 z-30 border-b border-slate-800/80 bg-[#070a0f]/90 backdrop-blur-md">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-4 py-3 sm:px-6">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-cyan-500/40 bg-gradient-to-br from-cyan-500/20 to-emerald-500/15 shadow-inner shadow-cyan-500/20">
              <Shield className="h-5 w-5 text-cyan-300" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-base font-bold tracking-tight text-white">
                  PatchGuard
                </h1>
                <span className="rounded border border-cyan-500/30 bg-cyan-500/10 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-cyan-300">
                  SecOps AI
                </span>
              </div>
              <p className="text-[11px] text-slate-400">
                Autonomous Multi-Agent AppSec, IaC &amp; Supply-Chain Auditor
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-[11px]">
            {/* Live Health Status Badges */}
            {health.status === "loading" && (
              <span className="inline-flex items-center gap-1.5 rounded-md border border-slate-800 bg-slate-900/90 px-2.5 py-1 font-mono text-slate-400">
                <Activity className="h-3 w-3 animate-pulse text-cyan-400" />
                Checking API...
              </span>
            )}

            {health.status === "offline" && (
              <button
                type="button"
                onClick={handleRefreshHealth}
                className="inline-flex items-center gap-1.5 rounded-md border border-rose-500/40 bg-rose-500/10 px-2.5 py-1 font-mono text-rose-300 transition hover:bg-rose-500/20"
              >
                <AlertTriangle className="h-3 w-3" />
                API Offline ({health.message})
                <RefreshCw className="h-3 w-3 opacity-80" />
              </button>
            )}

            {health.status === "ready" && (
              <>
                <span
                  title={`Models: ${health.data.models.join(" → ")}`}
                  className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 font-mono ${
                    health.data.groqConfigured
                      ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
                      : "border-amber-500/40 bg-amber-500/10 text-amber-300"
                  }`}
                >
                  {health.data.groqConfigured ? (
                    <CheckCircle2 className="h-3 w-3 text-emerald-400" />
                  ) : (
                    <AlertTriangle className="h-3 w-3 text-amber-400" />
                  )}
                  {health.data.groqConfigured
                    ? `Groq Ready (${health.data.models.length} models)`
                    : "Groq Key Missing"}
                </span>

                <span
                  title={
                    health.data.githubTokenConfigured
                      ? "Authenticated GitHub REST API quota (5,000 req/h)"
                      : "Unauthenticated GitHub REST API quota (60 req/h)"
                  }
                  className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 font-mono ${
                    health.data.githubTokenConfigured
                      ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                      : "border-slate-800 bg-slate-900/90 text-slate-300"
                  }`}
                >
                  <GitBranch className="h-3 w-3 text-cyan-400" />
                  {health.data.githubTokenConfigured ? "GitHub 5k/h" : "GitHub 60/h"}
                </span>

                <button
                  type="button"
                  onClick={handleRefreshHealth}
                  title="Refresh /api/health status"
                  className="inline-flex items-center rounded-md border border-slate-800 bg-slate-900/90 p-1.5 text-slate-400 transition hover:border-cyan-500/40 hover:text-cyan-300"
                >
                  <RefreshCw className="h-3 w-3" />
                </button>
              </>
            )}

            <span className="hidden items-center gap-1.5 rounded-md border border-slate-800 bg-slate-900/90 px-2.5 py-1 font-mono text-slate-300 lg:inline-flex">
              <Lock className="h-3 w-3 text-emerald-400" />
              Anti-SSRF + Prompt Guard
            </span>
            <span className="hidden items-center gap-1.5 rounded-md border border-slate-800 bg-slate-900/90 px-2.5 py-1 font-mono text-slate-300 xl:inline-flex">
              <Sparkles className="h-3 w-3 text-cyan-400" />
              OSV.dev + 4-Agent Red-Team Loop
            </span>
          </div>
        </div>
      </header>

      {/* Main Workspace */}
      <main className="mx-auto max-w-7xl space-y-5 px-4 py-6 sm:px-6">
        <AuditInputPanel
          isRunning={isRunning}
          forceFallback={forceFallback}
          onToggleForceFallback={setForceFallback}
          onLaunchAudit={handleLaunchAudit}
          onSelectDemo={handleSelectDemo}
          activeDemoId={activeDemoId}
        />

        {showTracePanel && (
          <PipelineTracePanel
            isRunning={isRunning}
            activeStage={activeStage}
            traces={traces}
            executionMode={executionMode}
            fallbackReason={fallbackReason}
            fallbackDetail={fallbackDetail}
            partialTriage={partialTriage}
            apiError={apiError}
            retryCountdown={retryCountdown}
            onCancel={handleCancel}
            onRetry={handleRetry}
            onRetryLive={handleRetryLive}
          />
        )}

        {snapshot && (
          <>
            <PostureOverview
              snapshot={snapshot}
              staticSignalsCount={staticFindings.length}
              activeSeverityFilter={severityFilter}
              onSelectSeverityFilter={handleSelectSeverityFilter}
              onOpenVerifiedTab={() => openResultsTab("verified")}
              onOpenRejectedTab={() => openResultsTab("rejected")}
              onOpenSurfaceTab={() => openResultsTab("surface")}
              fallbackReason={fallbackReason}
              fallbackDetail={fallbackDetail}
            />
            <ResultsDashboard
              snapshot={snapshot}
              staticFindings={staticFindings}
              activeTab={activeResultTab}
              onChangeTab={setActiveResultTab}
              severityFilter={severityFilter}
              onChangeSeverityFilter={setSeverityFilter}
            />
          </>
        )}
      </main>
    </div>
  );
}
