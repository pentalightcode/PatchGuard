"use client";

import { useState } from "react";
import { Check, Copy, FileCode2, GitCompare } from "lucide-react";
import type { PatchSnippet } from "@/types/audit";

interface PatchDiffViewerProps {
  patch: PatchSnippet;
}

export function PatchDiffViewer({ patch }: PatchDiffViewerProps) {
  const [view, setView] = useState<"unified" | "split">("unified");
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    const textToCopy = view === "unified" ? patch.unifiedDiff : patch.after;
    try {
      await navigator.clipboard.writeText(textToCopy);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard API may be blocked in restricted contexts
    }
  };

  return (
    <div className="mt-3 overflow-hidden rounded-lg border border-slate-800 bg-[#080c12]">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/90 bg-slate-900/70 px-3 py-2">
        <div className="flex items-center gap-2 text-xs text-slate-300">
          <GitCompare className="h-3.5 w-3.5 text-emerald-400" />
          <span className="font-semibold text-emerald-300">Minimal Patch</span>
          <span className="font-mono text-slate-400">{patch.file}</span>
        </div>

        <div className="flex items-center gap-2">
          <div className="inline-flex rounded-md border border-slate-800 bg-slate-950 p-0.5 text-[11px]">
            <button
              type="button"
              onClick={() => setView("unified")}
              className={`rounded px-2 py-0.5 font-medium transition ${
                view === "unified"
                  ? "bg-slate-800 text-cyan-300"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              Unified Diff
            </button>
            <button
              type="button"
              onClick={() => setView("split")}
              className={`rounded px-2 py-0.5 font-medium transition ${
                view === "split"
                  ? "bg-slate-800 text-cyan-300"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              Before / After
            </button>
          </div>

          <button
            type="button"
            onClick={handleCopy}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700/80 bg-slate-800/80 px-2.5 py-1 text-[11px] font-medium text-slate-200 transition hover:border-cyan-500/50 hover:text-cyan-200"
          >
            {copied ? (
              <>
                <Check className="h-3 w-3 text-emerald-400" />
                <span className="text-emerald-300">Copied</span>
              </>
            ) : (
              <>
                <Copy className="h-3 w-3" />
                <span>Copy {view === "unified" ? "Diff" : "After"}</span>
              </>
            )}
          </button>
        </div>
      </div>

      {patch.explanation && (
        <div className="border-b border-slate-800/60 bg-emerald-950/15 px-3 py-1.5 text-xs text-slate-300">
          <FileCode2 className="mr-1.5 inline h-3.5 w-3.5 text-emerald-400" />
          {patch.explanation}
        </div>
      )}

      {view === "unified" ? (
        <pre className="max-h-72 overflow-x-auto overflow-y-auto p-3 font-mono text-xs leading-5">
          {patch.unifiedDiff.split("\n").map((line, i) => {
            const isAdded = line.startsWith("+") && !line.startsWith("+++");
            const isRemoved = line.startsWith("-") && !line.startsWith("---");
            const isHunk = line.startsWith("@@");
            const rowClass = isAdded
              ? "bg-emerald-500/10 text-emerald-300"
              : isRemoved
                ? "bg-rose-500/10 text-rose-300"
                : isHunk
                  ? "text-cyan-400"
                  : "text-slate-400";
            return (
              <div key={i} className={`px-1.5 ${rowClass}`}>
                {line || " "}
              </div>
            );
          })}
        </pre>
      ) : (
        <div className="grid divide-y divide-slate-800 md:grid-cols-2 md:divide-x md:divide-y-0">
          <div className="min-w-0">
            <div className="border-b border-slate-800/70 bg-rose-950/20 px-3 py-1 font-mono text-[11px] font-semibold text-rose-300">
              - Vulnerable (Before)
            </div>
            <pre className="max-h-64 overflow-auto p-3 font-mono text-xs leading-5 text-rose-200/90">
              {patch.before}
            </pre>
          </div>
          <div className="min-w-0">
            <div className="border-b border-slate-800/70 bg-emerald-950/20 px-3 py-1 font-mono text-[11px] font-semibold text-emerald-300">
              + Hardened (After)
            </div>
            <pre className="max-h-64 overflow-auto p-3 font-mono text-xs leading-5 text-emerald-200/90">
              {patch.after}
            </pre>
          </div>
        </div>
      )}
    </div>
  );
}
