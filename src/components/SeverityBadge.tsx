import type { SecurityPosture, Severity } from "@/types/audit";

const SEVERITY_STYLES: Record<Severity, string> = {
  critical: "border-rose-500/40 bg-rose-500/15 text-rose-300",
  high: "border-orange-500/40 bg-orange-500/15 text-orange-300",
  medium: "border-amber-500/40 bg-amber-500/15 text-amber-300",
  low: "border-sky-500/40 bg-sky-500/15 text-sky-300",
};

const SEVERITY_DOT: Record<Severity, string> = {
  critical: "bg-rose-400",
  high: "bg-orange-400",
  medium: "bg-amber-400",
  low: "bg-sky-400",
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wider ${SEVERITY_STYLES[severity]}`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${SEVERITY_DOT[severity]}`} />
      {severity}
    </span>
  );
}

const GRADE_STYLES: Record<SecurityPosture["grade"], string> = {
  A: "border-emerald-500/50 bg-emerald-500/15 text-emerald-300",
  B: "border-teal-500/50 bg-teal-500/15 text-teal-300",
  C: "border-amber-500/50 bg-amber-500/15 text-amber-300",
  D: "border-orange-500/50 bg-orange-500/15 text-orange-300",
  F: "border-rose-500/50 bg-rose-500/15 text-rose-300",
};

export function GradeBadge({ grade }: { grade: SecurityPosture["grade"] }) {
  return (
    <span
      className={`inline-flex h-10 w-10 items-center justify-center rounded-lg border font-mono text-lg font-bold ${GRADE_STYLES[grade]}`}
    >
      {grade}
    </span>
  );
}
