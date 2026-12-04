"use client";

import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Clock,
  Cpu,
  Loader2,
  ShieldAlert,
  Square,
  Terminal,
} from "lucide-react";
import type { AgentId, AgentTraceStep, TriageResult } from "@/types/audit";
import { PIPELINE_STAGES, type ExecutionMode } from "@/components/lib/auditOrchestrator";

interface PipelineTracePanelProps {
  isRunning: boolean;
  activeStage: AgentId | null;
  traces: AgentTraceStep[];
  executionMode: ExecutionMode | null;
  partialTriage: Omit<TriageResult, "trace"> | null;
  errorMessage: string | null;
  onCancel: () => void;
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

export function PipelineTracePanel({
  isRunning,
  activeStage,
  traces,
  executionMode,
  partialTriage,
  errorMessage,
  onCancel,
}: PipelineTracePanelProps) {
  const completedCount = traces.length;
  const totalCount = PIPELINE_STAGES.length;
  const progressPct = Math.round((completedCount / totalCount) * 100);
  const totalDurationMs = traces.reduce((acc, t) => acc + t.durationMs, 0);

  return (
    <section className="rounded-xl border border-slate-800/90 bg-[#0b1018]/95 p-4 shadow-lg shadow-black/30">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/80 pb-3">
        <div className="flex items-center gap-2.5">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-cyan-500/30 bg-cyan-500/10 text-cyan-300">
            <Terminal className="h-4 w-4" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h2 className="text-sm font-semibold text-slate-100">
                6-Stage Multi-Agent Telemetry
              </h2>
              {executionMode === "fallback" && (
                <span className="rounded border border-amber-500/40 bg-amber-500/10 px-2 py-0.5 font-mono text-[10px] font-medium text-amber-300">
                  Local Fallback Simulation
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

      {/* Progress Bar */}
      <div className="mt-3">
        <div className="h-2 w-full overflow-hidden rounded-full bg-slate-900 ring-1 ring-slate-800">
          <div
            className={`h-full transition-all duration-300 ${
              errorMessage
                ? "bg-rose-500"
                : completedCount === totalCount
                  ? "bg-gradient-to-r from-cyan-400 to-emerald-400"
                  : "bg-gradient-to-r from-cyan-500 to-sky-400"
            }`}
            style={{ width: `${Math.max(progressPct, isRunning ? 8 : 0)}%` }}
          />
        </div>
      </div>

      {errorMessage && (
        <div className="mt-3 flex items-start gap-2 rounded-lg border border-rose-500/40 bg-rose-950/30 px-3 py-2.5 text-xs text-rose-200">
          <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
          <div>
            <p className="font-semibold">Pipeline interrupted</p>
            <p className="mt-0.5 text-rose-300/90">{errorMessage}</p>
          </div>
        </div>
      )}

      {/* Stage Trace Rows */}
      <div className="mt-3 grid gap-2">
        {PIPELINE_STAGES.map((stage) => {
          const trace = traces.find((t) => t.step === stage.id);
          const isCurrent = isRunning && activeStage === stage.id && !trace;
          const status = trace ? trace.status : isCurrent ? "running" : "pending";

          return (
            <div
              key={stage.id}
              className={`rounded-lg border px-3 py-2 transition ${
                isCurrent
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
                      {trace ? trace.summary : stage.role}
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
