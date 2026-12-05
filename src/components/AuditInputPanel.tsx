"use client";

import { useState } from "react";
import {
  Code2,
  FilePlus2,
  GitBranch,
  Play,
  ShieldCheck,
  Sparkles,
  Trash2,
  Zap,
} from "lucide-react";
import type { CollectRequest, DemoScenario } from "@/types/audit";
import { DEMO_SCENARIOS } from "@/data/demos";

export type InputTab = "github" | "paste";

interface EditableFile {
  id: string;
  path: string;
  content: string;
}

interface AuditInputPanelProps {
  isRunning: boolean;
  forceFallback: boolean;
  onToggleForceFallback: (val: boolean) => void;
  onLaunchAudit: (request: CollectRequest) => void;
  onSelectDemo: (scenario: DemoScenario) => void;
  activeDemoId: string | null;
}

const DEFAULT_PASTE_FILES: EditableFile[] = [
  {
    id: "file-1",
    path: "package.json",
    content: `{
  "name": "payment-webhook",
  "version": "1.0.0",
  "dependencies": {
    "jsonwebtoken": "8.5.1",
    "lodash": "4.17.20"
  }
}`,
  },
  {
    id: "file-2",
    path: "Dockerfile",
    content: `FROM node:20-alpine
WORKDIR /app
COPY . .
RUN npm install
CMD ["npm", "start"]`,
  },
];

const GITHUB_REPO_PATTERN = /^https:\/\/github\.com\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+\/?$/;

export function AuditInputPanel({
  isRunning,
  forceFallback,
  onToggleForceFallback,
  onLaunchAudit,
  onSelectDemo,
  activeDemoId,
}: AuditInputPanelProps) {
  const [tab, setTab] = useState<InputTab>("github");
  const [repoUrl, setRepoUrl] = useState("https://github.com/acme/finpay-checkout-api");
  const [projectName, setProjectName] = useState("custom/payment-webhook");
  const [files, setFiles] = useState<EditableFile[]>(DEFAULT_PASTE_FILES);
  const [activeFileId, setActiveFileId] = useState<string>(DEFAULT_PASTE_FILES[0].id);
  const [validationError, setValidationError] = useState<string | null>(null);

  const activeFile = files.find((f) => f.id === activeFileId) ?? files[0];

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setValidationError(null);

    if (tab === "github") {
      const trimmed = repoUrl.trim();
      if (!GITHUB_REPO_PATTERN.test(trimmed)) {
        setValidationError(
          "Enter a valid public GitHub repository URL: https://github.com/<owner>/<repo>"
        );
        return;
      }
      onLaunchAudit({ mode: "github", repoUrl: trimmed });
      return;
    }

    const nonEmptyFiles = files
      .map((f) => ({ path: f.path.trim(), content: f.content }))
      .filter((f) => f.path.length > 0 && f.content.trim().length > 0);

    if (nonEmptyFiles.length === 0) {
      setValidationError("Provide at least one non-empty file path and code/manifest snippet.");
      return;
    }

    onLaunchAudit({
      mode: "snippet",
      projectName: projectName.trim() || "custom/pasted-manifests",
      files: nonEmptyFiles,
    });
  };

  const handleAddFile = () => {
    const nextIndex = files.length + 1;
    const newFile: EditableFile = {
      id: `file-${Date.now()}`,
      path: `src/route-${nextIndex}.ts`,
      content: "// Paste route handler, Dockerfile, workflow YAML, or manifest here\n",
    };
    setFiles((prev) => [...prev, newFile]);
    setActiveFileId(newFile.id);
  };

  const handleRemoveFile = (id: string) => {
    if (files.length <= 1) return;
    const next = files.filter((f) => f.id !== id);
    setFiles(next);
    if (activeFileId === id) {
      setActiveFileId(next[0].id);
    }
  };

  const handleLoadDemoIntoEditor = (scenario: DemoScenario) => {
    setValidationError(null);
    setTab("paste");
    setProjectName(scenario.repoName);
    const mapped = scenario.files.map((f, idx) => ({
      id: `demo-${scenario.id}-${idx}`,
      path: f.path,
      content: f.content,
    }));
    setFiles(mapped);
    setActiveFileId(mapped[0].id);
    onSelectDemo(scenario);
  };

  return (
    <section className="rounded-xl border border-slate-800/90 bg-[#0b1018]/95 p-5 shadow-xl shadow-black/40">
      {/* Top Bar: Mode Tabs + API Execution Toggle */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/80 pb-4">
        <div className="inline-flex rounded-lg border border-slate-800 bg-[#070a0f] p-1">
          <button
            type="button"
            onClick={() => {
              setTab("github");
              setValidationError(null);
            }}
            className={`inline-flex items-center gap-2 rounded-md px-3.5 py-1.5 text-xs font-semibold transition ${
              tab === "github"
                ? "bg-cyan-500/15 text-cyan-300 ring-1 ring-cyan-500/40"
                : "text-slate-400 hover:text-slate-200"
            }`}
          >
            <GitBranch className="h-3.5 w-3.5" />
            Public GitHub Repo
          </button>
          <button
            type="button"
            onClick={() => {
              setTab("paste");
              setValidationError(null);
            }}
            className={`inline-flex items-center gap-2 rounded-md px-3.5 py-1.5 text-xs font-semibold transition ${
              tab === "paste"
                ? "bg-cyan-500/15 text-cyan-300 ring-1 ring-cyan-500/40"
                : "text-slate-400 hover:text-slate-200"
            }`}
          >
            <Code2 className="h-3.5 w-3.5" />
            Paste Code / Manifests
          </button>
        </div>

        <div className="flex items-center gap-2">
          <span className="hidden items-center gap-1.5 rounded-md border border-emerald-500/25 bg-emerald-500/10 px-2.5 py-1 text-[11px] font-medium text-emerald-300 sm:inline-flex">
            <ShieldCheck className="h-3.5 w-3.5" />
            Zero-Login Instant Access
          </span>

          <button
            type="button"
            onClick={() => onToggleForceFallback(!forceFallback)}
            title="Switch between Live API routes (with automatic fallback on 404) and pure Local Simulation"
            className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 font-mono text-[11px] transition ${
              forceFallback
                ? "border-amber-500/40 bg-amber-500/10 text-amber-300"
                : "border-slate-700 bg-slate-900 text-slate-300 hover:border-cyan-500/40"
            }`}
          >
            <span
              className={`h-1.5 w-1.5 rounded-full ${
                forceFallback ? "bg-amber-400" : "bg-emerald-400"
              }`}
            />
            {forceFallback ? "Mode: Local Mock" : "Mode: Auto Live -> Fallback"}
          </button>
        </div>
      </div>

      {/* Main Input Form */}
      <form onSubmit={handleSubmit} className="mt-4">
        {tab === "github" ? (
          <div className="space-y-3">
            <label
              htmlFor="github-url-input"
              className="block text-xs font-medium text-slate-300"
            >
              Target Public GitHub Repository URL
            </label>
            <div className="flex flex-col gap-2.5 sm:flex-row">
              <div className="relative flex-1">
                <GitBranch className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
                <input
                  id="github-url-input"
                  name="repoUrl"
                  type="url"
                  value={repoUrl}
                  onChange={(e) => {
                    setRepoUrl(e.target.value);
                    setValidationError(null);
                  }}
                  placeholder="https://github.com/owner/repo"
                  className="w-full rounded-lg border border-slate-800 bg-[#070a0f] py-2.5 pl-10 pr-4 font-mono text-sm text-slate-100 placeholder:text-slate-600 focus:border-cyan-500/60 focus:outline-none focus:ring-2 focus:ring-cyan-500/20"
                />
              </div>
              <button
                type="submit"
                disabled={isRunning}
                className="inline-flex items-center justify-center gap-2 rounded-lg bg-gradient-to-r from-cyan-500 to-emerald-500 px-5 py-2.5 text-sm font-semibold text-slate-950 shadow-lg shadow-cyan-500/20 transition hover:brightness-110 disabled:cursor-not-allowed disabled:opacity-50"
              >
                <Play className="h-4 w-4 fill-current" />
                {isRunning ? "Auditing..." : "Run Security Audit"}
              </button>
            </div>
            <p className="text-[11px] text-slate-500">
              Anti-SSRF enforced: strictly accepts public{" "}
              <code className="font-mono text-slate-400">https://github.com/&lt;owner&gt;/&lt;repo&gt;</code>{" "}
              URLs. Fetches manifests, IaC, CI workflows &amp; API routes with prompt-injection delimiter isolation.
            </p>
          </div>
        ) : (
          <div className="space-y-3">
            <div className="flex flex-col gap-3 sm:flex-row sm:items-end">
              <div className="flex-1">
                <label
                  htmlFor="project-name-input"
                  className="mb-1 block text-xs font-medium text-slate-300"
                >
                  Workspace / Service Label
                </label>
                <input
                  id="project-name-input"
                  name="projectName"
                  type="text"
                  value={projectName}
                  onChange={(e) => setProjectName(e.target.value)}
                  placeholder="custom/my-service"
                  className="w-full rounded-lg border border-slate-800 bg-[#070a0f] px-3 py-2 font-mono text-xs text-slate-100 focus:border-cyan-500/60 focus:outline-none"
                />
              </div>
              <button
                type="button"
                onClick={handleAddFile}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 transition hover:border-cyan-500/40 hover:text-cyan-200"
              >
                <FilePlus2 className="h-3.5 w-3.5 text-cyan-400" />
                Add File
              </button>
              <button
                type="submit"
                disabled={isRunning}
                className="inline-flex items-center justify-center gap-2 rounded-lg bg-gradient-to-r from-cyan-500 to-emerald-500 px-5 py-2 text-xs font-semibold text-slate-950 shadow-lg shadow-cyan-500/20 transition hover:brightness-110 disabled:cursor-not-allowed disabled:opacity-50"
              >
                <Play className="h-3.5 w-3.5 fill-current" />
                {isRunning ? "Auditing..." : "Audit Pasted Files"}
              </button>
            </div>

            {/* File Tabs */}
            <div className="flex flex-wrap items-center gap-1.5">
              {files.map((file) => {
                const isActive = file.id === activeFile.id;
                return (
                  <div
                    key={file.id}
                    className={`group inline-flex items-center rounded-md border text-xs transition ${
                      isActive
                        ? "border-cyan-500/50 bg-cyan-500/10 text-cyan-200"
                        : "border-slate-800 bg-slate-900/70 text-slate-400 hover:text-slate-200"
                    }`}
                  >
                    <button
                      type="button"
                      onClick={() => setActiveFileId(file.id)}
                      className="px-2.5 py-1 font-mono text-[11px]"
                    >
                      {file.path || "untitled"}
                    </button>
                    {files.length > 1 && (
                      <button
                        type="button"
                        onClick={() => handleRemoveFile(file.id)}
                        aria-label={`Remove ${file.path}`}
                        className="pr-2 text-slate-500 hover:text-rose-400"
                      >
                        <Trash2 className="h-3 w-3" />
                      </button>
                    )}
                  </div>
                );
              })}
            </div>

            {/* Active File Editor */}
            <div className="overflow-hidden rounded-lg border border-slate-800 bg-[#070a0f]">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 bg-slate-900/50 px-3 py-1.5">
                <div className="flex min-w-0 flex-1 items-center gap-2">
                  <label
                    htmlFor="snippet-file-path"
                    className="shrink-0 text-[11px] font-medium text-slate-400"
                  >
                    File path:
                  </label>
                  <input
                    id="snippet-file-path"
                    name="filePath"
                    type="text"
                    value={activeFile.path}
                    onChange={(e) => {
                      const val = e.target.value;
                      setFiles((prev) =>
                        prev.map((f) => (f.id === activeFile.id ? { ...f, path: val } : f))
                      );
                    }}
                    placeholder="e.g. Dockerfile, package.json, src/app/api/auth/route.ts"
                    className="min-w-0 flex-1 rounded border border-slate-800 bg-[#0b1018] px-2 py-0.5 font-mono text-xs text-cyan-200 focus:border-cyan-500/50 focus:outline-none sm:max-w-xs"
                  />
                </div>
                <span className="shrink-0 font-mono text-[10px] text-slate-500">
                  {activeFile.content.split("\n").length} lines
                </span>
              </div>
              <textarea
                id="snippet-file-content"
                name="fileContent"
                aria-label="Snippet file content"
                value={activeFile.content}
                onChange={(e) => {
                  const val = e.target.value;
                  setFiles((prev) =>
                    prev.map((f) => (f.id === activeFile.id ? { ...f, content: val } : f))
                  );
                }}
                rows={8}
                spellCheck={false}
                placeholder="Paste Dockerfile, package.json, requirements.txt, GitHub workflow YAML, or API route code..."
                className="w-full resize-y bg-transparent p-3 font-mono text-xs leading-5 text-slate-200 placeholder:text-slate-600 focus:outline-none"
              />
            </div>
          </div>
        )}

        {validationError && (
          <p className="mt-2.5 text-xs font-medium text-rose-400">{validationError}</p>
        )}
      </form>

      {/* 3x 1-Click Vulnerable Demo Buttons */}
      <div className="mt-5 border-t border-slate-800/80 pt-4">
        <div className="mb-2.5 flex items-center justify-between gap-2">
          <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-300">
            <Sparkles className="h-3.5 w-3.5 text-cyan-400" />
            <span>1-Click Vulnerable Demos</span>
          </div>
          <span className="text-[11px] text-slate-500">
            Loads realistic vulnerable targets &amp; triggers the 6-agent pipeline immediately
          </span>
        </div>

        <div className="grid gap-2.5 md:grid-cols-3">
          {DEMO_SCENARIOS.map((scenario) => {
            const isSelected = activeDemoId === scenario.id;
            return (
              <button
                key={scenario.id}
                type="button"
                disabled={isRunning}
                onClick={() => handleLoadDemoIntoEditor(scenario)}
                className={`group flex flex-col justify-between rounded-lg border p-3 text-left transition disabled:cursor-not-allowed disabled:opacity-50 ${
                  isSelected
                    ? "border-cyan-500/60 bg-cyan-500/10 shadow-sm shadow-cyan-500/10"
                    : "border-slate-800 bg-slate-900/45 hover:border-cyan-500/40 hover:bg-slate-900/90"
                }`}
              >
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="rounded border border-slate-700/80 bg-slate-800/80 px-1.5 py-0.5 font-mono text-[10px] text-cyan-300">
                      {scenario.badge}
                    </span>
                    <Zap className="h-3.5 w-3.5 text-slate-500 transition group-hover:text-cyan-400" />
                  </div>
                  <p className="mt-2 text-xs font-semibold text-slate-100">
                    {scenario.title}
                  </p>
                  <p className="mt-1 line-clamp-2 text-[11px] leading-relaxed text-slate-400">
                    {scenario.subtitle}
                  </p>
                </div>
                <div className="mt-2.5 flex items-center justify-between border-t border-slate-800/70 pt-2 font-mono text-[10px] text-slate-500">
                  <span>{scenario.files.length} files</span>
                  <span className="text-cyan-400 group-hover:underline">Launch Demo →</span>
                </div>
              </button>
            );
          })}
        </div>
      </div>
    </section>
  );
}
