"use client";

import { useState } from "react";
import {
  AlertTriangle,
  ArrowRight,
  Check,
  Download,
  FileJson,
  FileText,
  Layers,
  Radar,
  ShieldAlert,
  ShieldCheck,
  Target,
} from "lucide-react";
import type { FullAuditSnapshot, Severity } from "@/types/audit";
import type { FallbackReason } from "@/components/lib/auditOrchestrator";
import { GradeBadge } from "@/components/SeverityBadge";

interface PostureOverviewProps {
  snapshot: FullAuditSnapshot;
  staticSignalsCount: number;
  activeSeverityFilter: Severity | "all";
  onSelectSeverityFilter: (severity: Severity | "all") => void;
  onOpenVerifiedTab: () => void;
  onOpenRejectedTab: () => void;
  onOpenSurfaceTab: () => void;
  fallbackReason?: FallbackReason;
  fallbackDetail?: string | null;
}

function downloadFile(filename: string, content: string, mimeType: string) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}

function getScoreStroke(score: number): string {
  if (score >= 80) return "#10b981";
  if (score >= 60) return "#f59e0b";
  if (score >= 40) return "#f97316";
  return "#f43f5e";
}

export function PostureOverview({
  snapshot,
  staticSignalsCount,
  activeSeverityFilter,
  onSelectSeverityFilter,
  onOpenVerifiedTab,
  onOpenRejectedTab,
  onOpenSurfaceTab,
  fallbackReason = null,
  fallbackDetail = null,
}: PostureOverviewProps) {
  const [copiedMd, setCopiedMd] = useState(false);
  const { posture } = snapshot;

  const safeFileSlug = snapshot.repoName.replace(/[^A-Za-z0-9_.-]+/g, "-");
  const radius = 38;
  const circumference = 2 * Math.PI * radius;
  const dashOffset = circumference - (Math.max(0, Math.min(100, posture.score)) / 100) * circumference;

  const handleExportMarkdown = () => {
    downloadFile(
      `${safeFileSlug}-patchguard-report.md`,
      snapshot.markdownReport,
      "text/markdown;charset=utf-8"
    );
  };

  const handleExportJson = () => {
    downloadFile(
      `${safeFileSlug}-patchguard-audit.json`,
      JSON.stringify(snapshot, null, 2),
      "application/json;charset=utf-8"
    );
  };

  const handleCopyMarkdown = async () => {
    try {
      await navigator.clipboard.writeText(snapshot.markdownReport);
      setCopiedMd(true);
      setTimeout(() => setCopiedMd(false), 1800);
    } catch {
      // Clipboard blocked
    }
  };

  const severityTiles: Array<{
    key: Severity;
    label: string;
    count: number;
    ring: string;
    text: string;
  }> = [
    {
      key: "critical",
      label: "Critical",
      count: posture.counts.critical,
      ring: "border-rose-500/35 bg-rose-500/10 hover:border-rose-400/70",
      text: "text-rose-300",
    },
    {
      key: "high",
      label: "High",
      count: posture.counts.high,
      ring: "border-orange-500/35 bg-orange-500/10 hover:border-orange-400/70",
      text: "text-orange-300",
    },
    {
      key: "medium",
      label: "Medium",
      count: posture.counts.medium,
      ring: "border-amber-500/35 bg-amber-500/10 hover:border-amber-400/70",
      text: "text-amber-300",
    },
    {
      key: "low",
      label: "Low",
      count: posture.counts.low,
      ring: "border-sky-500/35 bg-sky-500/10 hover:border-sky-400/70",
      text: "text-sky-300",
    },
  ];

  return (
    <section className="rounded-xl border border-slate-800/90 bg-[#0b1018]/95 p-5 shadow-xl shadow-black/40">
      {fallbackReason === "unavailable" && (
        <div
          role="alert"
          className="mb-4 flex items-start gap-2.5 rounded-lg border border-amber-500/50 bg-amber-950/35 px-3.5 py-2.5 text-xs text-amber-100"
        >
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
          <div>
            <span className="font-semibold text-amber-200">
              Simulated Fallback Output:
            </span>{" "}
            {fallbackDetail ??
              "Backend API was unreachable during this run, so results below are simulated locally."}
          </div>
        </div>
      )}

      {/* Header + Export Actions */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/80 pb-4">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-base font-bold tracking-tight text-slate-100">
              {snapshot.repoName}
            </h2>
            <span className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[11px] text-slate-400">
              {snapshot.stats.keptFiles} files · {staticSignalsCount} static signals ·{" "}
              {snapshot.dependencies.length} deps · {snapshot.osvVulnerabilities.length} OSV CVEs
            </span>
          </div>
          {snapshot.sourceUrl && (
            <p className="mt-0.5 font-mono text-xs text-cyan-400/80">{snapshot.sourceUrl}</p>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleCopyMarkdown}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 transition hover:border-slate-600 hover:text-white"
          >
            {copiedMd ? (
              <>
                <Check className="h-3.5 w-3.5 text-emerald-400" />
                <span className="text-emerald-300">Copied MD</span>
              </>
            ) : (
              <>
                <FileText className="h-3.5 w-3.5 text-slate-400" />
                <span>Copy MD</span>
              </>
            )}
          </button>

          <button
            type="button"
            onClick={handleExportMarkdown}
            className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-3 py-1.5 text-xs font-semibold text-cyan-200 transition hover:bg-cyan-500/20"
          >
            <Download className="h-3.5 w-3.5" />
            Export Markdown Report
          </button>

          <button
            type="button"
            onClick={handleExportJson}
            className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-1.5 text-xs font-semibold text-emerald-200 transition hover:bg-emerald-500/20"
          >
            <FileJson className="h-3.5 w-3.5" />
            Export JSON
          </button>
        </div>
      </div>

      {/* Main Grid: Posture Gauge + Severity Counters + Top Priorities */}
      <div className="mt-4 grid gap-4 lg:grid-cols-12">
        {/* Posture Score Gauge */}
        <div className="flex flex-col items-start gap-4 rounded-xl border border-slate-800 bg-[#080c12] p-4 sm:flex-row sm:items-center lg:col-span-4">
          <div className="relative flex h-24 w-24 shrink-0 items-center justify-center">
            <svg className="h-24 w-24 -rotate-90" viewBox="0 0 96 96">
              <circle
                cx="48"
                cy="48"
                r={radius}
                stroke="#1e293b"
                strokeWidth="8"
                fill="transparent"
              />
              <circle
                cx="48"
                cy="48"
                r={radius}
                stroke={getScoreStroke(posture.score)}
                strokeWidth="8"
                strokeLinecap="round"
                fill="transparent"
                strokeDasharray={circumference}
                strokeDashoffset={dashOffset}
                className="transition-all duration-700"
              />
            </svg>
            <div className="absolute inset-0 flex flex-col items-center justify-center">
              <span className="font-mono text-2xl font-bold text-white">{posture.score}</span>
              <span className="text-[10px] uppercase tracking-wider text-slate-400">/ 100</span>
            </div>
          </div>

          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-2.5">
              <GradeBadge grade={posture.grade} />
              <div>
                <p className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                  Security Posture
                </p>
                <p className="text-sm font-semibold text-slate-100">
                  {posture.score >= 80
                    ? "Hardened"
                    : posture.score >= 60
                      ? "Moderate Risk"
                      : "Action Required"}
                </p>
              </div>
            </div>
            <p className="mt-2.5 text-xs leading-relaxed text-slate-400">{posture.summary}</p>
          </div>
        </div>

        {/* Severity Counters (clickable filters) */}
        <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4 lg:col-span-4">
          {severityTiles.map((tile) => {
            const isSelected = activeSeverityFilter === tile.key;
            return (
              <button
                key={tile.key}
                type="button"
                onClick={() =>
                  onSelectSeverityFilter(isSelected ? "all" : tile.key)
                }
                className={`flex flex-col justify-between rounded-xl border p-3 text-left transition ${tile.ring} ${
                  isSelected ? "ring-2 ring-cyan-400/70" : ""
                }`}
              >
                <span className={`text-[11px] font-semibold uppercase tracking-wider ${tile.text}`}>
                  {tile.label}
                </span>
                <div className="mt-2 flex items-baseline justify-between">
                  <span className="font-mono text-2xl font-bold text-slate-100">
                    {tile.count}
                  </span>
                  <span className="text-[10px] text-slate-400">
                    {isSelected ? "Filtered" : "Filter"}
                  </span>
                </div>
              </button>
            );
          })}

          {/* Bottom summary strip inside counters column */}
          <div className="col-span-2 grid gap-2 sm:col-span-4 sm:grid-cols-3">
            <button
              type="button"
              onClick={onOpenVerifiedTab}
              className="flex items-center justify-between rounded-lg border border-slate-800 bg-[#080c12] px-3 py-2 text-left text-xs transition hover:border-cyan-500/40"
            >
              <span className="inline-flex items-center gap-1.5 text-slate-300">
                <ShieldAlert className="h-3.5 w-3.5 text-cyan-400" />
                <span>
                  <strong className="font-mono text-white">{snapshot.findings.length}</strong>{" "}
                  Verified
                </span>
              </span>
              <ArrowRight className="h-3 w-3 text-slate-500" />
            </button>

            <button
              type="button"
              onClick={onOpenSurfaceTab}
              className="flex items-center justify-between rounded-lg border border-slate-800 bg-[#080c12] px-3 py-2 text-left text-xs transition hover:border-amber-500/40"
            >
              <span className="inline-flex items-center gap-1.5 text-slate-300">
                <Radar className="h-3.5 w-3.5 text-amber-400" />
                <span>
                  <strong className="font-mono text-amber-200">{staticSignalsCount}</strong>{" "}
                  Static Signals
                </span>
              </span>
              <ArrowRight className="h-3 w-3 text-slate-500" />
            </button>

            <button
              type="button"
              onClick={onOpenRejectedTab}
              title="Inspect false positives eliminated by Agent 3 Red Team Verifier"
              className="group flex items-center justify-between rounded-lg border border-emerald-500/35 bg-emerald-950/20 px-3 py-2 text-left text-xs transition hover:border-emerald-400/70 hover:bg-emerald-950/35"
            >
              <span className="inline-flex items-center gap-1.5 text-emerald-200">
                <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
                <span>
                  <strong className="font-mono text-emerald-300">
                    {snapshot.rejectedFindings.length}
                  </strong>{" "}
                  Rejected FP
                </span>
              </span>
              <ArrowRight className="h-3 w-3 text-emerald-400 transition group-hover:translate-x-0.5" />
            </button>
          </div>
        </div>

        {/* Top Priorities */}
        <div className="rounded-xl border border-slate-800 bg-[#080c12] p-4 lg:col-span-4">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-cyan-300">
            <Target className="h-3.5 w-3.5" />
            Top Remediation Priorities
          </div>
          {posture.topPriorities.length === 0 ? (
            <p className="mt-2.5 text-xs text-slate-400">
              No urgent remediation items flagged.
            </p>
          ) : (
            <ol className="mt-2.5 space-y-2">
              {posture.topPriorities.map((item, idx) => (
                <li key={idx} className="flex items-start gap-2 text-xs text-slate-300">
                  <span className="mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded bg-slate-800 font-mono text-[10px] font-bold text-cyan-300">
                    {idx + 1}
                  </span>
                  <span className="leading-snug">{item}</span>
                </li>
              ))}
            </ol>
          )}
          {snapshot.triage.stack.length > 0 && (
            <div className="mt-3 flex flex-wrap items-center gap-1.5 border-t border-slate-800/80 pt-2.5">
              <Layers className="h-3.5 w-3.5 text-slate-500" />
              {snapshot.triage.stack.map((tech) => (
                <span
                  key={tech}
                  className="rounded border border-slate-800 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-300"
                >
                  {tech}
                </span>
              ))}
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
