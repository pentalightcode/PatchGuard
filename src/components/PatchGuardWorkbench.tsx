"use client";

import { useRef, useState } from "react";
import { Lock, Shield, Sparkles } from "lucide-react";
import type {
  AgentId,
  AgentTraceStep,
  CollectRequest,
  DemoScenario,
  FullAuditSnapshot,
  Severity,
  TriageResult,
} from "@/types/audit";
import {
  runAuditPipeline,
  type ExecutionMode,
} from "@/components/lib/auditOrchestrator";
import { AuditInputPanel } from "@/components/AuditInputPanel";
import { PipelineTracePanel } from "@/components/PipelineTracePanel";
import { PostureOverview } from "@/components/PostureOverview";
import { ResultsDashboard } from "@/components/ResultsDashboard";

export function PatchGuardWorkbench() {
  const [isRunning, setIsRunning] = useState(false);
  const [forceFallback, setForceFallback] = useState(false);
  const [activeDemoId, setActiveDemoId] = useState<string | null>(null);
  const [activeStage, setActiveStage] = useState<AgentId | null>(null);
  const [traces, setTraces] = useState<AgentTraceStep[]>([]);
  const [executionMode, setExecutionMode] = useState<ExecutionMode | null>(null);
  const [partialTriage, setPartialTriage] = useState<Omit<TriageResult, "trace"> | null>(null);
  const [snapshot, setSnapshot] = useState<FullAuditSnapshot | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [severityFilter, setSeverityFilter] = useState<Severity | "all">("all");

  const abortRef = useRef<AbortController | null>(null);

  const executeAudit = async (request: CollectRequest, demoId: string | null) => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    setIsRunning(true);
    setActiveDemoId(demoId);
    setActiveStage("collector");
    setTraces([]);
    setExecutionMode(null);
    setPartialTriage(null);
    setSnapshot(null);
    setErrorMessage(null);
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
          onPartialTriage: (triage) => {
            setPartialTriage(triage);
          },
        },
        {
          forceFallback,
          signal: controller.signal,
        }
      );

      setSnapshot(outcome.snapshot);
      setExecutionMode(outcome.mode);
      setActiveStage(null);
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") {
        setErrorMessage("Audit aborted by operator.");
      } else {
        setErrorMessage(
          err instanceof Error ? err.message : "Unexpected error while running audit pipeline."
        );
      }
      setActiveStage(null);
    } finally {
      setIsRunning(false);
    }
  };

  const handleCancel = () => {
    abortRef.current?.abort();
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

  const showTracePanel = isRunning || traces.length > 0 || errorMessage !== null;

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
            <span className="inline-flex items-center gap-1.5 rounded-md border border-slate-800 bg-slate-900/90 px-2.5 py-1 font-mono text-slate-300">
              <Lock className="h-3 w-3 text-emerald-400" />
              Anti-SSRF + Prompt Guard
            </span>
            <span className="inline-flex items-center gap-1.5 rounded-md border border-slate-800 bg-slate-900/90 px-2.5 py-1 font-mono text-slate-300">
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
            partialTriage={partialTriage}
            errorMessage={errorMessage}
            onCancel={handleCancel}
          />
        )}

        {snapshot && (
          <>
            <PostureOverview
              snapshot={snapshot}
              activeSeverityFilter={severityFilter}
              onSelectSeverityFilter={setSeverityFilter}
            />
            <ResultsDashboard
              snapshot={snapshot}
              severityFilter={severityFilter}
              onChangeSeverityFilter={setSeverityFilter}
            />
          </>
        )}
      </main>
    </div>
  );
}
