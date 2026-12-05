"use client";

import {
  Activity,
  AlertOctagon,
  AlertTriangle,
  CheckCircle2,
  Clock,
  Cpu,
  Loader2,
  RotateCcw,
  ShieldAlert,
  Square,
  Terminal,
} from "lucide-react";
import type { AgentId, AgentTraceStep, TriageResult } from "@/types/audit";
import {
  PIPELINE_STAGES,
  type ApiErrorKind,
  type ExecutionMode,
  type FallbackReason,
} from "@/components/lib/auditOrchestrator";

export interface UiApiError {
  message: string;
  status?: number;
  kind?: ApiErrorKind;
  stage?: AgentId;
  endpoint?: string;
  retryAfterSeconds?: number;
}

interface PipelineTracePanelProps {
  isRunning: boolean;
  activeStage: AgentId | null;
  traces: AgentTraceStep[];
  executionMode: ExecutionMode | null;
  fallbackReason: FallbackReason;
  fallbackDetail: string | null;
  partialTriage: Omit<TriageResult, "trace"> | null;
  apiError: UiApiError | null;
  retryCountdown: number;
  onCancel: () => void;
  onRetry: () => void;
  onRetryLive: () => void;
}

function getStatusBadge(status: AgentTraceStep["status"] | "running" | "pending") {
  switch (status) {
    case "ok":
      return (
        <span className="inline-flex items-center gap-1 rounded border border-emerald-500/40 bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase text-emerald-300">
          <CheckCircle2 className="h-3 w-3" /> ok
        </span>
      );
    case "fallback":
      return (
        <span className="inline-flex items-center gap-1 rounded border border-amber-500/40 bg-amber-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase text-amber-300">
          <AlertTriangle className="h-3 w-3" /> fallback
        </span>
      );
    case "error":
      return (
        <span className="inline-flex items-center gap-1 rounded border border-rose-500/40 bg-rose-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase text-rose-300">
          <ShieldAlert className="h-3 w-3" /> error
        </span>
      );
    case "skipped":
      return (
        <span className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-800/70 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase text-slate-400">
          skipped
        </span>
      );
    case "running":
      return (
        <span className="inline-flex items-center gap-1 rounded border border-cyan-500/40 bg-cyan-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase text-cyan-300">
          <Loader2 className="h-3 w-3 animate-spin" /> running
        </span>
      );
    default:
      return (
        <span className="inline-flex items-center gap-1 rounded border border-slate-800 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] uppercase text-slate-500">
          queued
        </span>
      );
  }
}

function getErrorHeading(err: UiApiError): string {
  if (err.status === 429 || err.kind === "rate-limit") {
    return "HTTP 429 · Rate Limit Exceeded";
  }
  if (err.status === 413 || err.kind === "payload-too-large") {
    return "HTTP 413 · Payload Too Large";
  }
  if (err.status === 400 || err.status === 422 || err.kind === "validation") {
    return `HTTP ${err.status ?? 400} · Request Validation Rejected`;
  }
  if (err.status) {
    return `HTTP ${err.status} · Pipeline Stage Error`;
  }
  return "Pipeline Interrupted";
}

export function PipelineTracePanel({
  isRunning,
  activeStage,
  traces,
  executionMode,
  fallbackReason,
  fallbackDetail,
  partialTriage,
  apiError,
  retryCountdown,
  onCancel,
  onRetry,
  onRetryLive,
}: PipelineTracePanelProps) {
  const completedCount = traces.length;
  const totalCount = PIPELINE_STAGES.length;
  const progressPct = Math.round((completedCount / totalCount) * 100);
  const totalDurationMs = traces.reduce((acc, t) => acc + t.durationMs, 0);

  const canRetry =
    !isRunning &&
    apiError !== null &&
    (apiError.kind === "rate-limit" || apiError.kind === "server");

  return (
    <section className="rounded-xl border border-slate-800/90 bg-[#0b1018]/95 p-4 shadow-lg shadow-black/30">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/80 pb-3">
        <div className="flex items-center gap-2.5">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-cyan-500/30 bg-cyan-500/10 text-cyan-300">
            <Terminal className="h-4 w-4" />
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-sm font-semibold text-slate-100">
                6-Stage Multi-Agent Telemetry
              </h2>
              {executionMode === "fallback" && (
                <span className="rounded border border-amber-500/40 bg-amber-500/10 px-2 py-0.5 font-mono text-[10px] font-medium text-amber-300">
                  {fallbackReason === "manual"
                    ? "Manual Local Mock"
                    : "Fallback Triggered (API Unreachable)"}
                </span>
              )}
              {executionMode === "live" && (
                <span className="rounded border border-emerald-500/40 bg-emerald-500/10 px-2 py-0.5 font-mono text-[10px] font-medium text-emerald-300">
                  Live API Pipeline
                </span>
              )}
            </div>
            <p className="text-xs text-slate-400">
              Sequential Vercel-safe orchestration: Collect → OSV → Triage → Audit → Red Team → Patch
            </p>
          </div>
        </div>

        <div className="flex items-center gap-3">
          <div className="text-right font-mono text-xs">
            <span className="font-semibold text-cyan-300">
              {completedCount}/{totalCount}
            </span>{" "}
            <span className="text-slate-400">steps</span>
            {totalDurationMs > 0 && (
              <span className="ml-2 text-slate-500">({totalDurationMs} ms)</span>
            )}
          </div>
          {isRunning && (
            <button
              type="button"
              onClick={onCancel}
              className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/15 px-2.5 py-1.5 text-xs font-medium text-rose-200 transition hover:bg-rose-500/25"
            >
              <Square className="h-3 w-3 fill-current" />
              Abort
            </button>
          )}
        </div>
      </div>

      {/* Explicit Anti-Silent-Fallback Alert Banner */}
      {fallbackReason === "unavailable" && (
        <div
          role="alert"
          className="mt-3 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-amber-500/50 bg-amber-950/35 px-3.5 py-2.5 text-xs text-amber-100"
        >
          <div className="flex items-start gap-2.5">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
            <div>
              <p className="font-semibold text-amber-200">
                Warning: Live API Unavailable — Local Fallback Simulation Active
              </p>
              <p className="mt-0.5 text-amber-200/85">
                {fallbackDetail ??
                  "One or more backend endpoints could not be reached. Results shown are simulated locally rather than live Groq + OSV.dev output."}
              </p>
            </div>
          </div>
          {!isRunning && (
            <button
              type="button"
              onClick={onRetryLive}
              className="inline-flex items-center gap-1.5 rounded-md border border-amber-400/50 bg-amber-500/20 px-3 py-1.5 font-mono text-[11px] font-semibold text-amber-100 transition hover:bg-amber-500/30"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              Retry Live Pipeline
            </button>
          )}
        </div>
      )}

      {/* Progress Bar */}
      <div className="mt-3">
        <div className="h-2 w-full overflow-hidden rounded-full bg-slate-900 ring-1 ring-slate-800">
          <div
            className={`h-full transition-all duration-300 ${
              apiError
                ? "bg-rose-500"
                : fallbackReason === "unavailable"
                  ? "bg-amber-400"
                  : completedCount === totalCount
                    ? "bg-gradient-to-r from-cyan-400 to-emerald-400"
                    : "bg-gradient-to-r from-cyan-500 to-sky-400"
            }`}
            style={{ width: `${Math.max(progressPct, isRunning ? 8 : 0)}%` }}
          />
        </div>
      </div>

      {/* Explicit API Error Box (400 / 413 / 429 / 500) */}
      {apiError && (
        <div
          role="alert"
          className="mt-3 flex flex-wrap items-start justify-between gap-3 rounded-lg border border-rose-500/45 bg-rose-950/35 px-3.5 py-3 text-xs text-rose-100"
        >
          <div className="flex items-start gap-2.5">
            <AlertOctagon className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <p className="font-semibold text-rose-200">{getErrorHeading(apiError)}</p>
                {apiError.endpoint && (
                  <span className="rounded border border-rose-500/30 bg-rose-950/60 px-1.5 py-0.5 font-mono text-[10px] text-rose-300">
                    POST {apiError.endpoint}
                  </span>
                )}
              </div>
              <p className="mt-1 text-rose-200/90">{apiError.message}</p>
              {apiError.kind === "rate-limit" && (
                <p className="mt-1 font-mono text-[11px] text-amber-300">
                  {retryCountdown > 0
                    ? `Rate limit active — retry unlocked in ${retryCountdown}s.`
                    : "Cooldown complete — ready to retry."}
                </p>
              )}
              {apiError.kind === "payload-too-large" && (
                <p className="mt-1 text-[11px] text-rose-300/80">
                  Reduce the number or size of pasted files (max 25 files, 1.5 MB total request payload).
                </p>
              )}
            </div>
          </div>

          {canRetry && (
            <button
              type="button"
              disabled={apiError.kind === "rate-limit" && retryCountdown > 0}
              onClick={onRetry}
              className="inline-flex items-center gap-1.5 rounded-md border border-rose-400/50 bg-rose-500/20 px-3 py-1.5 font-mono text-[11px] font-semibold text-rose-100 transition hover:bg-rose-500/30 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              {apiError.kind === "rate-limit" && retryCountdown > 0
                ? `Retry in ${retryCountdown}s`
                : "Retry Audit"}
            </button>
          )}
        </div>
      )}

      {/* Stage Trace Rows */}
      <div className="mt-3 grid gap-2">
        {PIPELINE_STAGES.map((stage) => {
          const trace = traces.find((t) => t.step === stage.id);
          const isFailed = !isRunning && apiError?.stage === stage.id && !trace;
          const isCurrent = isRunning && activeStage === stage.id && !trace;
          const status = trace
            ? trace.status
            : isFailed
              ? "error"
              : isCurrent
                ? "running"
                : "pending";

          return (
            <div
              key={stage.id}
              className={`rounded-lg border px-3 py-2 transition ${
                isFailed
                  ? "border-rose-500/50 bg-rose-950/20"
                  : isCurrent
                    ? "border-cyan-500/40 bg-cyan-950/15"
                    : trace
                      ? "border-slate-800 bg-slate-900/50"
                      : "border-slate-800/50 bg-slate-950/40 opacity-65"
              }`}
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2.5">
                  <span className="flex h-5 w-5 items-center justify-center rounded bg-slate-800 font-mono text-[11px] font-semibold text-slate-300">
                    {stage.order}
                  </span>
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-xs font-semibold text-slate-100">
                        {trace?.label ?? stage.label}
                      </span>
                      {getStatusBadge(status)}
                    </div>
                    <p className="text-[11px] text-slate-400">
                      {isFailed && apiError
                        ? apiError.message
                        : trace
                          ? trace.summary
                          : stage.role}
                    </p>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-slate-400">
                  {trace?.modelUsed && (
                    <span className="inline-flex items-center gap-1 rounded border border-slate-700/70 bg-slate-900 px-2 py-0.5 text-slate-300">
                      <Cpu className="h-3 w-3 text-cyan-400" />
                      {trace.modelUsed}
                    </span>
                  )}
                  {trace ? (
                    <span className="inline-flex items-center gap-1 text-slate-300">
                      <Clock className="h-3 w-3 text-slate-500" />
                      {trace.durationMs}ms
                    </span>
                  ) : (
                    <span className="text-slate-600">{stage.endpoint}</span>
                  )}
                </div>
              </div>
            </div>
          );
        })}
      </div>

      {/* Live Triage Pill Preview while steps 4-6 continue */}
      {partialTriage && isRunning && (
        <div className="mt-3 flex flex-wrap items-center gap-2 rounded-lg border border-slate-800 bg-slate-900/60 px-3 py-2 text-xs">
          <Activity className="h-3.5 w-3.5 text-cyan-400" />
          <span className="font-medium text-slate-300">Surface Mapped:</span>
          {partialTriage.stack.map((tech) => (
            <span
              key={tech}
              className="rounded border border-slate-700 bg-slate-800/80 px-1.5 py-0.5 font-mono text-[11px] text-cyan-200"
            >
              {tech}
            </span>
          ))}
        </div>
      )}
    </section>
  );
}
