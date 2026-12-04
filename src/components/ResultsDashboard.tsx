"use client";

import { useMemo, useState } from "react";
import {
  Ban,
  CheckCircle2,
  ExternalLink,
  FileWarning,
  Filter,
  Package,
  Search,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
} from "lucide-react";
import type { FullAuditSnapshot, Severity } from "@/types/audit";
import { SeverityBadge } from "@/components/SeverityBadge";
import { PatchDiffViewer } from "@/components/PatchDiffViewer";

interface ResultsDashboardProps {
  snapshot: FullAuditSnapshot;
  severityFilter: Severity | "all";
  onChangeSeverityFilter: (severity: Severity | "all") => void;
}

type ResultTab = "verified" | "rejected" | "surface";

const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
};

export function ResultsDashboard({
  snapshot,
  severityFilter,
  onChangeSeverityFilter,
}: ResultsDashboardProps) {
  const [activeTab, setActiveTab] = useState<ResultTab>("verified");
  const [searchQuery, setSearchQuery] = useState("");

  const filteredFindings = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return [...snapshot.findings]
      .sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity])
      .filter((f) => {
        if (severityFilter !== "all" && f.severity !== severityFilter) return false;
        if (!q) return true;
        return (
          f.title.toLowerCase().includes(q) ||
          f.file.toLowerCase().includes(q) ||
          f.description.toLowerCase().includes(q) ||
          (f.cweOrCve?.toLowerCase().includes(q) ?? false)
        );
      });
  }, [snapshot.findings, severityFilter, searchQuery]);

  return (
    <section className="rounded-xl border border-slate-800/90 bg-[#0b1018]/95 shadow-xl shadow-black/40">
      {/* Tab Navigation */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/80 px-5 pt-4">
        <div className="flex flex-wrap items-center gap-1">
          <button
            type="button"
            onClick={() => setActiveTab("verified")}
            className={`inline-flex items-center gap-2 border-b-2 px-3.5 pb-3 text-xs font-semibold transition ${
              activeTab === "verified"
                ? "border-cyan-400 text-cyan-300"
                : "border-transparent text-slate-400 hover:text-slate-200"
            }`}
          >
            <ShieldAlert className="h-3.5 w-3.5" />
            Verified Findings
            <span className="rounded-full bg-slate-800 px-2 py-0.5 font-mono text-[10px] text-slate-200">
              {snapshot.findings.length}
            </span>
          </button>

          <button
            type="button"
            onClick={() => setActiveTab("rejected")}
            className={`inline-flex items-center gap-2 border-b-2 px-3.5 pb-3 text-xs font-semibold transition ${
              activeTab === "rejected"
                ? "border-emerald-400 text-emerald-300"
                : "border-transparent text-slate-400 hover:text-slate-200"
            }`}
          >
            <Ban className="h-3.5 w-3.5" />
            Rejected False Positives
            <span className="rounded-full bg-slate-800 px-2 py-0.5 font-mono text-[10px] text-emerald-300">
              {snapshot.rejectedFindings.length}
            </span>
          </button>

          <button
            type="button"
            onClick={() => setActiveTab("surface")}
            className={`inline-flex items-center gap-2 border-b-2 px-3.5 pb-3 text-xs font-semibold transition ${
              activeTab === "surface"
                ? "border-cyan-400 text-cyan-300"
                : "border-transparent text-slate-400 hover:text-slate-200"
            }`}
          >
            <Package className="h-3.5 w-3.5" />
            Attack Surface &amp; OSV CVEs
            <span className="rounded-full bg-slate-800 px-2 py-0.5 font-mono text-[10px] text-slate-300">
              {snapshot.osvVulnerabilities.length}
            </span>
          </button>
        </div>

        {/* Filter Controls for Verified Tab */}
        {activeTab === "verified" && (
          <div className="flex flex-wrap items-center gap-2 pb-3">
            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search file, CVE, title..."
                className="w-48 rounded-lg border border-slate-800 bg-[#070a0f] py-1.5 pl-8 pr-3 text-xs text-slate-200 placeholder:text-slate-600 focus:border-cyan-500/50 focus:outline-none"
              />
            </div>

            <div className="inline-flex items-center gap-1 rounded-lg border border-slate-800 bg-[#070a0f] p-1 text-[11px]">
              <Filter className="mx-1 h-3 w-3 text-slate-500" />
              {(["all", "critical", "high", "medium", "low"] as const).map((sev) => (
                <button
                  key={sev}
                  type="button"
                  onClick={() => onChangeSeverityFilter(sev)}
                  className={`rounded px-2 py-0.5 font-medium capitalize transition ${
                    severityFilter === sev
                      ? "bg-slate-800 text-cyan-300"
                      : "text-slate-400 hover:text-slate-200"
                  }`}
                >
                  {sev}
                </button>
              ))}
            </div>
          </div>
        )}
      </div>

      {/* Tab Body */}
      <div className="p-5">
        {activeTab === "verified" && (
          <div className="space-y-4">
            {filteredFindings.length === 0 ? (
              <div className="rounded-lg border border-slate-800 bg-[#080c12] p-8 text-center">
                <ShieldCheck className="mx-auto h-8 w-8 text-emerald-400" />
                <p className="mt-2 text-sm font-semibold text-slate-200">
                  No findings match the current filter
                </p>
                <p className="mt-1 text-xs text-slate-400">
                  {severityFilter !== "all" || searchQuery
                    ? "Reset severity filter or search query to inspect all verified findings."
                    : "Agent 3 verified zero active vulnerabilities for this target."}
                </p>
              </div>
            ) : (
              filteredFindings.map((finding) => (
                <article
                  key={finding.id}
                  className="rounded-xl border border-slate-800 bg-[#080c12] p-4 transition hover:border-slate-700"
                >
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="space-y-1.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <SeverityBadge severity={finding.severity} />
                        <span className="rounded border border-slate-700/80 bg-slate-900 px-2 py-0.5 font-mono text-[10px] uppercase text-slate-300">
                          {finding.category}
                        </span>
                        <span className="rounded border border-slate-800 bg-slate-900/90 px-2 py-0.5 font-mono text-[10px] text-cyan-300">
                          {finding.source}
                        </span>
                        {finding.cweOrCve && (
                          <span className="rounded border border-violet-500/30 bg-violet-500/10 px-2 py-0.5 font-mono text-[10px] text-violet-300">
                            {finding.cweOrCve}
                          </span>
                        )}
                      </div>

                      <h3 className="text-sm font-semibold text-slate-100">
                        {finding.title}
                      </h3>

                      <div className="flex flex-wrap items-center gap-2 font-mono text-xs text-slate-400">
                        <FileWarning className="h-3.5 w-3.5 text-amber-400" />
                        <span className="text-cyan-300">{finding.file}</span>
                        {finding.lineRange && (
                          <span className="rounded bg-slate-900 px-1.5 py-0.5 text-[11px] text-slate-300">
                            {finding.lineRange}
                          </span>
                        )}
                      </div>
                    </div>

                    {/* Confidence & Exploitability */}
                    <div className="flex items-center gap-2">
                      <div className="rounded-lg border border-slate-800 bg-slate-900/80 px-2.5 py-1.5 text-right">
                        <div className="text-[10px] uppercase tracking-wider text-slate-500">
                          Confidence
                        </div>
                        <div className="font-mono text-xs font-bold text-emerald-300">
                          {finding.confidence}%
                        </div>
                      </div>
                      <div className="rounded-lg border border-slate-800 bg-slate-900/80 px-2.5 py-1.5 text-right">
                        <div className="text-[10px] uppercase tracking-wider text-slate-500">
                          Exploitability
                        </div>
                        <div className="font-mono text-xs font-bold uppercase text-amber-300">
                          {finding.exploitability}
                        </div>
                      </div>
                    </div>
                  </div>

                  <p className="mt-3 text-xs leading-relaxed text-slate-300">
                    {finding.description}
                  </p>

                  {/* Cited Evidence */}
                  <div className="mt-3">
                    <div className="mb-1 font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                      Cited Evidence
                    </div>
                    <pre className="overflow-x-auto rounded-lg border border-slate-800/90 bg-[#05080d] p-2.5 font-mono text-xs leading-5 text-amber-200/90">
                      {finding.evidence}
                    </pre>
                  </div>

                  {/* Agent 3 Red Team Verification Note */}
                  <div className="mt-3 flex items-start gap-2 rounded-lg border border-emerald-500/20 bg-emerald-950/15 px-3 py-2 text-xs text-emerald-200/90">
                    <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" />
                    <div>
                      <span className="font-semibold text-emerald-300">
                        Agent 3 Red Team Verification:{" "}
                      </span>
                      {finding.verificationNote}
                    </div>
                  </div>

                  {/* Remediation Steps */}
                  {finding.remediationSteps.length > 0 && (
                    <div className="mt-3">
                      <div className="mb-1 text-[11px] font-semibold text-slate-300">
                        Remediation Steps
                      </div>
                      <ul className="space-y-1 text-xs text-slate-400">
                        {finding.remediationSteps.map((step, idx) => (
                          <li key={idx} className="flex items-start gap-2">
                            <span className="font-mono text-cyan-400">•</span>
                            <span>{step}</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}

                  {/* Minimal Patch Diff */}
                  {finding.patch && <PatchDiffViewer patch={finding.patch} />}
                </article>
              ))
            )}
          </div>
        )}

        {activeTab === "rejected" && (
          <div className="space-y-3">
            <div className="rounded-lg border border-emerald-500/25 bg-emerald-950/15 px-3.5 py-2.5 text-xs text-emerald-200">
              <strong>Anti-False-Positive Gate (Agent 3 — Red Team Verifier):</strong> Every
              candidate finding from static rules and Agent 2 is challenged against raw file
              context. Unreachable, placeholder, or misclassified alerts are rejected below.
            </div>

            {snapshot.rejectedFindings.length === 0 ? (
              <div className="rounded-lg border border-slate-800 bg-[#080c12] p-6 text-center text-xs text-slate-400">
                No false positives were flagged for rejection in this run.
              </div>
            ) : (
              snapshot.rejectedFindings.map((rej) => (
                <div
                  key={rej.id}
                  className="rounded-xl border border-slate-800 bg-[#080c12] p-4"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <ShieldX className="h-4 w-4 text-emerald-400" />
                      <h3 className="text-xs font-semibold text-slate-100">{rej.title}</h3>
                    </div>
                    <span className="rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase text-emerald-300">
                      Rejected (False Positive)
                    </span>
                  </div>
                  <p className="mt-1 font-mono text-[11px] text-cyan-300/90">{rej.file}</p>
                  <p className="mt-2 text-xs leading-relaxed text-slate-300">
                    <span className="font-semibold text-slate-200">Rationale: </span>
                    {rej.reasonRejected}
                  </p>
                </div>
              ))
            )}
          </div>
        )}

        {activeTab === "surface" && (
          <div className="space-y-5">
            {/* Attack Surface Summary */}
            <div className="rounded-xl border border-slate-800 bg-[#080c12] p-4">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-cyan-300">
                Agent 1 — Attack Surface Summary
              </h3>
              <p className="mt-2 text-xs leading-relaxed text-slate-300">
                {snapshot.triage.attackSurfaceSummary}
              </p>

              {snapshot.triage.entryPoints.length > 0 && (
                <div className="mt-3 flex flex-wrap items-center gap-1.5">
                  <span className="text-[11px] font-medium text-slate-400">Entry Points:</span>
                  {snapshot.triage.entryPoints.map((ep) => (
                    <span
                      key={ep}
                      className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[11px] text-amber-200"
                    >
                      {ep}
                    </span>
                  ))}
                </div>
              )}

              {snapshot.triage.criticalFiles.length > 0 && (
                <div className="mt-4 space-y-2">
                  <div className="text-[11px] font-semibold text-slate-400">
                    Prioritized Critical Files
                  </div>
                  <div className="grid gap-2 md:grid-cols-2">
                    {snapshot.triage.criticalFiles.map((cf) => (
                      <div
                        key={cf.path}
                        className="rounded-lg border border-slate-800 bg-slate-900/50 p-2.5"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono text-xs text-cyan-300">{cf.path}</span>
                          <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] uppercase text-slate-300">
                            {cf.priority}
                          </span>
                        </div>
                        <p className="mt-1 text-[11px] text-slate-400">{cf.reason}</p>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>

            {/* OSV Vulnerabilities */}
            <div className="rounded-xl border border-slate-800 bg-[#080c12] p-4">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-cyan-300">
                OSV.dev Real-Time Supply-Chain Advisories ({snapshot.osvVulnerabilities.length})
              </h3>
              {snapshot.osvVulnerabilities.length === 0 ? (
                <p className="mt-2 text-xs text-slate-400">
                  No known OSV advisories matched for parsed dependencies ({snapshot.dependencies.length} checked).
                </p>
              ) : (
                <div className="mt-3 space-y-2">
                  {snapshot.osvVulnerabilities.map((vuln) => (
                    <div
                      key={vuln.id}
                      className="flex flex-wrap items-start justify-between gap-3 rounded-lg border border-slate-800 bg-slate-900/50 p-3"
                    >
                      <div className="space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <SeverityBadge severity={vuln.severity} />
                          <span className="font-mono text-xs font-semibold text-slate-100">
                            {vuln.packageName}@{vuln.version}
                          </span>
                          <span className="font-mono text-[11px] text-slate-400">
                            ({vuln.ecosystem})
                          </span>
                          <span className="rounded border border-slate-700 bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-cyan-300">
                            {vuln.id}
                          </span>
                        </div>
                        <p className="text-xs text-slate-300">{vuln.summary}</p>
                        <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-400">
                          {vuln.fixedVersion && (
                            <span className="text-emerald-300">
                              Fixed in: <code className="font-mono">{vuln.fixedVersion}</code>
                            </span>
                          )}
                          {vuln.aliases.length > 0 && (
                            <span className="font-mono text-slate-400">
                              Aliases: {vuln.aliases.join(", ")}
                            </span>
                          )}
                        </div>
                      </div>
                      {vuln.referenceUrl && (
                        <a
                          href={vuln.referenceUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] text-cyan-300 hover:border-cyan-500/50"
                        >
                          OSV.dev
                          <ExternalLink className="h-3 w-3" />
                        </a>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </section>
  );
}
