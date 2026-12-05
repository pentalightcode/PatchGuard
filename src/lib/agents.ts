import type {
  AgentTraceStep,
  AuditFinding,
  AuditRequest,
  AuditResponse,
  CollectedFile,
  FindingCategory,
  PatchSnippet,
  RejectedFinding,
  RemediateRequest,
  RemediateResponse,
  RemediatedFinding,
  SecurityPosture,
  Severity,
  StaticFinding,
  TriageRequest,
  TriageResult,
  VerifiedFinding,
  VerifyRequest,
  VerifyResponse,
} from "@/types/audit";
import {
  callGroqStructured,
  checkWithGroqPromptGuard,
} from "@/lib/groq";
import {
  AuditModelOutputSchema,
  RemediateModelOutputSchema,
  TriageCoreSchema,
  VerifyModelOutputSchema,
} from "@/lib/schemas";
import {
  ANTI_INJECTION_SYSTEM_DIRECTIVE,
  detectPromptInjectionSignals,
  wrapUntrustedFile,
} from "@/lib/security";

const SEVERITY_RANK: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
};

function prioritizeFiles(
  files: CollectedFile[],
  priorityPaths: string[] = []
): CollectedFile[] {
  if (priorityPaths.length === 0) return files;
  const rank = new Map<string, number>();
  priorityPaths.forEach((p, idx) => {
    if (!rank.has(p)) rank.set(p, idx);
  });
  return [...files].sort((a, b) => {
    const ra = rank.get(a.path) ?? Number.MAX_SAFE_INTEGER;
    const rb = rank.get(b.path) ?? Number.MAX_SAFE_INTEGER;
    return ra - rb;
  });
}

function sliceFileWindow(
  content: string,
  budget: number,
  focusLines?: number[]
): string {
  if (content.length <= budget) return content;

  if (!focusLines || focusLines.length === 0) {
    return `${content.slice(0, budget)}\n/* [truncated for context budget] */`;
  }

  const lines = content.split(/\r?\n/);
  const targetLine = Math.max(1, Math.min(lines.length, focusLines[0]));
  const startIdx = Math.max(0, targetLine - 18);
  const selected: string[] = [];
  let len = 0;

  for (let i = startIdx; i < lines.length; i++) {
    const next = lines[i];
    if (len + next.length + 1 > budget) break;
    selected.push(next);
    len += next.length + 1;
  }

  if (selected.length === 0) {
    return `${content.slice(0, budget)}\n/* [truncated for context budget] */`;
  }

  const prefix = startIdx > 0 ? `/* [lines ${startIdx + 1}-${startIdx + selected.length} of ${lines.length}] */\n` : "";
  const suffix = startIdx + selected.length < lines.length ? `\n/* [truncated] */` : "";
  return `${prefix}${selected.join("\n")}${suffix}`;
}

function formatFilesContext(
  files: CollectedFile[],
  maxTotalChars = 8_500,
  maxPerFileChars = 2_200,
  options?: {
    priorityPaths?: string[];
    focusLinesByFile?: Map<string, number[]>;
  }
): string {
  const ordered = prioritizeFiles(files, options?.priorityPaths);
  const chunks: string[] = [];
  let used = 0;

  for (const file of ordered) {
    if (used >= maxTotalChars) break;
    const budget = Math.min(maxPerFileChars, maxTotalChars - used);
    const body = sliceFileWindow(
      file.content,
      budget,
      options?.focusLinesByFile?.get(file.path)
    );
    const wrapped = wrapUntrustedFile(file.path, body);
    chunks.push(wrapped);
    used += wrapped.length;
  }

  return chunks.join("\n\n");
}

function buildTrace(
  step: AgentTraceStep["step"],
  label: string,
  status: AgentTraceStep["status"],
  durationMs: number,
  summary: string,
  modelUsed?: string
): AgentTraceStep {
  return {
    step,
    label,
    status,
    modelUsed,
    durationMs,
    summary,
    timestamp: new Date().toISOString(),
  };
}

function mapStaticCategory(cat: StaticFinding["category"]): FindingCategory {
  switch (cat) {
    case "secret":
      return "secrets";
    case "iac":
      return "iac";
    case "ci":
      return "ci-cd";
    case "supply-chain":
      return "supply-chain";
    default:
      return "injection";
  }
}

export function buildUnifiedDiff(
  file: string,
  before: string,
  after: string
): string {
  const beforeLines = before.split(/\r?\n/).map((l) => `- ${l}`);
  const afterLines = after.split(/\r?\n/).map((l) => `+ ${l}`);
  return [
    `--- a/${file}`,
    `+++ b/${file}`,
    `@@ -1,${Math.max(1, beforeLines.length)} +1,${Math.max(1, afterLines.length)} @@`,
    ...beforeLines,
    ...afterLines,
  ].join("\n");
}

export function computeSecurityPosture(
  findings: VerifiedFinding[],
  summary: string,
  topPriorities: string[]
): SecurityPosture {
  const counts: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  };

  for (const f of findings) {
    counts[f.severity] += 1;
  }

  const penalty =
    counts.critical * 24 +
    counts.high * 12 +
    counts.medium * 5 +
    counts.low * 2;
  const score = findings.length === 0 ? 100 : Math.max(5, 100 - penalty);

  let grade: SecurityPosture["grade"] = "F";
  if (score >= 90) grade = "A";
  else if (score >= 75) grade = "B";
  else if (score >= 60) grade = "C";
  else if (score >= 40) grade = "D";

  return {
    score,
    grade,
    summary,
    counts,
    topPriorities:
      topPriorities.length > 0
        ? topPriorities
        : findings.slice(0, 3).map((f) => `[${f.severity.toUpperCase()}] ${f.title} (${f.file})`),
  };
}

/* -------------------------------------------------------------------------- */
/* Agent 1: Surface Mapper & Stack Triage                                     */
/* -------------------------------------------------------------------------- */

function deterministicTriageFallback(req: TriageRequest): Omit<TriageResult, "trace"> {
  const stackSet = new Set<string>();
  const entryPoints: string[] = [];

  for (const file of req.files) {
    const lower = file.path.toLowerCase();
    if (lower.endsWith("package.json")) stackSet.add("Node.js");
    if (file.content.includes("next")) stackSet.add("Next.js");
    if (lower.endsWith(".ts") || lower.endsWith(".tsx")) stackSet.add("TypeScript");
    if (lower.endsWith(".py")) stackSet.add("Python");
    if (file.content.includes("FastAPI")) stackSet.add("FastAPI");
    if (lower.endsWith(".go")) stackSet.add("Go");
    if (lower.includes("dockerfile")) stackSet.add("Docker");
    if (lower.includes("docker-compose")) stackSet.add("Docker Compose");
    if (lower.includes(".github/workflows")) stackSet.add("GitHub Actions");

    if (lower.includes("/api/") || lower.includes("route.") || lower.includes("app.py") || lower.includes("main.py")) {
      entryPoints.push(file.path);
    }
  }

  const criticalFiles = req.files.slice(0, 8).map((f) => {
    const hitCount = req.staticFindings.filter((s) => s.file === f.path).length;
    const priority: "high" | "medium" | "low" =
      hitCount > 0 || f.category === "iac" || f.category === "ci"
        ? "high"
        : f.category === "dependency"
          ? "medium"
          : "low";
    return {
      path: f.path,
      reason:
        hitCount > 0
          ? `${hitCount} deterministic security signal(s) detected in ${f.category} surface.`
          : `Key ${f.category} artifact in attack surface.`,
      priority,
    };
  });

  return {
    stack: stackSet.size > 0 ? Array.from(stackSet) : ["Application Source"],
    entryPoints: entryPoints.length > 0 ? entryPoints : [req.files[0]?.path ?? "root"],
    criticalFiles,
    attackSurfaceSummary: `Analyzed ${req.files.length} files and ${req.dependencies.length} dependencies in ${req.repoName}. Detected ${req.staticFindings.length} initial static signals across code, dependencies, and IaC/CI.`,
  };
}

export async function runTriageAgent(req: TriageRequest): Promise<TriageResult> {
  const startedAt = Date.now();
  const injectionSignals = detectPromptInjectionSignals(req.files);

  // Non-blocking prompt guard check on suspicious text if signals found
  let promptGuardNote = "";
  if (injectionSignals.length > 0) {
    const sample = injectionSignals.map((s) => `${s.file}:${s.line}: ${s.snippet}`).join("\n");
    const pg = await checkWithGroqPromptGuard(sample);
    promptGuardNote = pg?.flagged
      ? ` Prompt Guard flagged ${injectionSignals.length} untrusted instruction trap(s) and neutralized them.`
      : ` Neutralized ${injectionSignals.length} suspicious comment directive(s).`;
  }

  const systemPrompt = `${ANTI_INJECTION_SYSTEM_DIRECTIVE}

You are Agent 1 (Surface Mapper) in PatchGuard, an autonomous SecOps auditor.
Identify the technology stack, exposed entry points, and rank critical files for deep auditing.
Respond strictly as a JSON object with keys:
- "stack": string[] (e.g., ["Next.js", "TypeScript", "Docker"])
- "entryPoints": string[] (HTTP routes, CLI commands, workflow triggers, etc.)
- "criticalFiles": Array<{ "path": string, "reason": string, "priority": "high" | "medium" | "low" }>
- "attackSurfaceSummary": string (concise 2-3 sentence SecOps summary)`;

  const userPrompt = `Repository: ${req.repoName}
Files (${req.files.length}): ${req.files.map((f) => `${f.path} [${f.category}]`).join(", ")}
Dependencies (${req.dependencies.length}): ${req.dependencies
    .slice(0, 20)
    .map((d) => `${d.name}@${d.version} (${d.ecosystem})`)
    .join(", ")}
Static Pre-Scan Signals (${req.staticFindings.length}): ${JSON.stringify(
    req.staticFindings.slice(0, 15).map((s) => ({
      ruleId: s.ruleId,
      file: s.file,
      line: s.line,
      severity: s.severity,
      title: s.title,
    }))
  )}

Files to map:
${formatFilesContext(req.files, 6_500, 1_400, {
  priorityPaths: req.staticFindings.map((s) => s.file),
})}`;

  try {
    const res = await callGroqStructured({
      systemPrompt,
      userPrompt,
      schema: TriageCoreSchema,
      temperature: 0.1,
      maxTokens: 700,
    });

    return {
      ...res.data,
      trace: buildTrace(
        "triage",
        "Agent 1 — Surface Mapper",
        res.usedFallbackModel ? "fallback" : "ok",
        Date.now() - startedAt,
        `Mapped ${res.data.stack.length} stack components, ${res.data.entryPoints.length} entry points, and ${res.data.criticalFiles.length} critical files.${promptGuardNote}`,
        res.modelUsed
      ),
    };
  } catch (err) {
    const fallback = deterministicTriageFallback(req);
    const reason = err instanceof Error ? err.message : "LLM unavailable";
    return {
      ...fallback,
      trace: buildTrace(
        "triage",
        "Agent 1 — Surface Mapper",
        "fallback",
        Date.now() - startedAt,
        `Used deterministic surface mapper fallback (${reason}).${promptGuardNote}`,
        "deterministic-fallback"
      ),
    };
  }
}

/* -------------------------------------------------------------------------- */
/* Agent 2: AppSec, IaC & Supply-Chain Auditor                                */
/* -------------------------------------------------------------------------- */

function deterministicAuditFallback(req: AuditRequest): AuditFinding[] {
  const findings: AuditFinding[] = [];

  for (const st of req.staticFindings) {
    findings.push({
      id: `aud-${st.id}`,
      title: st.title,
      severity: st.severity,
      category: mapStaticCategory(st.category),
      file: st.file,
      lineRange: `${st.line}-${st.line}`,
      evidence: st.evidence,
      description: `Deterministic static rule ${st.ruleId} matched suspicious pattern in ${st.file} at line ${st.line}.`,
      source: "static",
    });
  }

  for (const vuln of req.osvVulnerabilities.slice(0, 8)) {
    const manifest =
      req.files.find(
        (f) =>
          f.category === "dependency" &&
          f.content.toLowerCase().includes(vuln.packageName.toLowerCase())
      )?.path ?? "package.json";

    findings.push({
      id: `aud-osv-${vuln.id.toLowerCase()}`,
      title: `Vulnerable dependency ${vuln.packageName}@${vuln.version} (${vuln.id})`,
      severity: vuln.severity,
      category: "supply-chain",
      file: manifest,
      evidence: `${vuln.packageName}@${vuln.version} (${vuln.ecosystem})`,
      description: `${vuln.summary}${vuln.fixedVersion ? ` Fixed in ${vuln.fixedVersion}.` : ""}`,
      source: "osv",
      cweOrCve: vuln.aliases[0] ?? vuln.id,
    });
  }

  return findings.sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity]);
}

export async function runAuditAgent(req: AuditRequest): Promise<AuditResponse> {
  const startedAt = Date.now();

  const systemPrompt = `${ANTI_INJECTION_SYSTEM_DIRECTIVE}

You are Agent 2 (AppSec, IaC & Supply-Chain Auditor) in PatchGuard.
Cross-correlate the untrusted code files, triage map, deterministic static findings, and REAL OSV.dev CVEs.
RULES:
1. Ground EVERY finding in actual file paths, exact snippets/lines from the provided files, or the provided OSV.dev advisories.
2. NEVER invent CVE IDs not present in the input OSV vulnerabilities list.
3. Produce 1 to 8 high-signal, concise findings (include cross-file/AI-correlated issues missed by regex; keep descriptions to 1-2 crisp sentences).
Respond strictly as JSON:
{
  "findings": [
    {
      "id": "find-1",
      "title": "...",
      "severity": "critical" | "high" | "medium" | "low",
      "category": "supply-chain" | "iac" | "ci-cd" | "auth" | "injection" | "secrets" | "misconfig",
      "file": "exact/path/from/input",
      "lineRange": "12-15",
      "evidence": "exact code line or dependency snippet",
      "description": "concise technical risk explanation",
      "source": "osv" | "static" | "ai-correlated",
      "cweOrCve": "CWE-xxx or CVE-xxxx-xxxx"
    }
  ]
}`;

  const priorityPaths = [
    ...req.triage.criticalFiles
      .filter((c) => c.priority !== "low")
      .map((c) => c.path),
    ...req.staticFindings.map((s) => s.file),
  ];
  const focusLines = new Map<string, number[]>();
  for (const s of req.staticFindings) {
    const arr = focusLines.get(s.file) ?? [];
    arr.push(s.line);
    focusLines.set(s.file, arr);
  }

  const userPrompt = `Repository: ${req.repoName}
Triage: ${JSON.stringify({
    stack: req.triage.stack,
    entryPoints: req.triage.entryPoints.slice(0, 8),
    criticalPaths: req.triage.criticalFiles.slice(0, 8).map((c) => c.path),
  })}
Static Pre-Scan Findings (${req.staticFindings.length}):
${JSON.stringify(
  req.staticFindings.slice(0, 15).map((s) => ({
    ruleId: s.ruleId,
    severity: s.severity,
    file: s.file,
    line: s.line,
    title: s.title,
    evidence: s.evidence.slice(0, 110),
  }))
)}

Real OSV.dev Advisories (${req.osvVulnerabilities.length}):
${JSON.stringify(
  req.osvVulnerabilities.slice(0, 10).map((v) => ({
    id: v.id,
    pkg: `${v.packageName}@${v.version}`,
    severity: v.severity,
    fixed: v.fixedVersion,
    summary: v.summary.slice(0, 110),
  }))
)}

Source & Config Files:
${formatFilesContext(req.files, 8_500, 2_200, {
  priorityPaths,
  focusLinesByFile: focusLines,
})}`;

  try {
    const res = await callGroqStructured({
      systemPrompt,
      userPrompt,
      schema: AuditModelOutputSchema,
      temperature: 0.15,
      maxTokens: 1600,
    });

    const sorted = [...res.data.findings].sort(
      (a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity]
    );

    return {
      findings: sorted,
      trace: buildTrace(
        "audit",
        "Agent 2 — AppSec & IaC Auditor",
        res.usedFallbackModel ? "fallback" : "ok",
        Date.now() - startedAt,
        `Correlated ${sorted.length} candidate findings across code, IaC, CI/CD, and OSV.dev CVEs.`,
        res.modelUsed
      ),
    };
  } catch (err) {
    const fallback = deterministicAuditFallback(req);
    const reason = err instanceof Error ? err.message : "LLM unavailable";
    return {
      findings: fallback,
      trace: buildTrace(
        "audit",
        "Agent 2 — AppSec & IaC Auditor",
        "fallback",
        Date.now() - startedAt,
        `Used deterministic audit fallback (${reason}); produced ${fallback.length} grounded findings.`,
        "deterministic-fallback"
      ),
    };
  }
}

/* -------------------------------------------------------------------------- */
/* Agent 3: Red Team Verifier (Anti-False-Positive Gate)                      */
/* -------------------------------------------------------------------------- */

function isLikelyFalsePositive(
  finding: AuditFinding,
  files: CollectedFile[]
): string | null {
  const lowerFile = finding.file.toLowerCase();
  const lowerTitle = finding.title.toLowerCase();
  const matchedFile = files.find((f) => f.path === finding.file);

  if (lowerFile.endsWith(".env.example") || lowerFile.endsWith(".env.sample")) {
    return "Placeholder value in example environment template (.env.example), not a live production secret.";
  }

  if (
    lowerTitle.includes("secret") &&
    /(?:your[_-]|example|placeholder|changeme|dummy|test_)/i.test(finding.evidence)
  ) {
    return "Detected literal matches a placeholder/example string rather than an active credential.";
  }

  if (
    lowerFile.includes("test") &&
    (lowerTitle.includes("secret") || lowerTitle.includes("password"))
  ) {
    return "Test fixture credential isolated to automated test file.";
  }

  if (matchedFile && finding.source === "static" && /ignore\s+previous\s+instructions/i.test(finding.evidence)) {
    return "Comment contains prompt-injection text rather than executable security vulnerability.";
  }

  return null;
}

function deterministicVerifyFallback(req: VerifyRequest): {
  verifiedFindings: VerifiedFinding[];
  rejectedFindings: RejectedFinding[];
} {
  const verifiedFindings: VerifiedFinding[] = [];
  const rejectedFindings: RejectedFinding[] = [];

  for (const f of req.findings) {
    const rejectionReason = isLikelyFalsePositive(f, req.files);
    if (rejectionReason) {
      rejectedFindings.push({
        id: f.id,
        title: f.title,
        file: f.file,
        reasonRejected: rejectionReason,
      });
      continue;
    }

    verifiedFindings.push({
      ...f,
      confidence: f.source === "osv" ? 95 : f.source === "static" ? 86 : 78,
      verificationNote: `Confirmed evidence present in ${f.file} via ${f.source} correlation.`,
      exploitability:
        f.severity === "critical"
          ? "high"
          : f.severity === "high"
            ? "medium"
            : "low",
    });
  }

  return { verifiedFindings, rejectedFindings };
}

export async function runVerifyAgent(req: VerifyRequest): Promise<VerifyResponse> {
  const startedAt = Date.now();

  if (req.findings.length === 0) {
    return {
      verifiedFindings: [],
      rejectedFindings: [],
      trace: buildTrace(
        "verify",
        "Agent 3 — Red Team Verifier",
        "skipped",
        Date.now() - startedAt,
        "No candidate findings to challenge; zero verified alerts.",
        undefined
      ),
    };
  }

  const systemPrompt = `${ANTI_INJECTION_SYSTEM_DIRECTIVE}

You are Agent 3 (Red Team Verifier) in PatchGuard.
Your job is to rigorously CHALLENGE every candidate finding from Agent 2 against the raw source files.
- Reject false positives (e.g., .env.example placeholders, unreachable code, safe wrappers, prompt-injection decoy comments, non-exploitable patterns) into "rejectedFindings".
- Keep real vulnerabilities in "verifiedFindings", recalibrating severity if needed and assigning realistic "confidence" (0-100), "exploitability" ("high" | "medium" | "low"), and a concise "verificationNote".
- Classify EVERY input finding id in either "verifiedFindings" or "rejectedFindings". Do NOT repeat title/file/evidence/description; only return the verdict fields below.
Respond strictly as JSON:
{
  "verifiedFindings": [
    {
      "id": "exact id from input",
      "severity": "critical" | "high" | "medium" | "low",
      "confidence": 92,
      "exploitability": "high" | "medium" | "low",
      "verificationNote": "concise evidence-backed reason"
    }
  ],
  "rejectedFindings": [
    {
      "id": "exact id from input",
      "reasonRejected": "concise false-positive reason"
    }
  ]
}`;

  const referencedPaths = Array.from(new Set(req.findings.map((f) => f.file)));
  const referencedFiles = req.files.filter((f) => referencedPaths.includes(f.path));
  const filesForVerify =
    referencedFiles.length > 0 ? referencedFiles : req.files.slice(0, 3);

  const userPrompt = `Repository: ${req.repoName}
Candidate Findings to Challenge (${req.findings.length}):
${JSON.stringify(
  req.findings.slice(0, 12).map((f) => ({
    id: f.id,
    title: f.title,
    severity: f.severity,
    category: f.category,
    file: f.file,
    lineRange: f.lineRange,
    evidence: f.evidence.slice(0, 160),
    source: f.source,
    cweOrCve: f.cweOrCve,
  }))
)}

Raw Files for Verification:
${formatFilesContext(filesForVerify, 6_500, 2_000, {
  priorityPaths: referencedPaths,
})}`;

  try {
    const res = await callGroqStructured({
      systemPrompt,
      userPrompt,
      schema: VerifyModelOutputSchema,
      temperature: 0.1,
      maxTokens: 900,
    });

    const findingById = new Map(req.findings.map((f) => [f.id, f]));
    const seenIds = new Set<string>();
    const verifiedFindings: VerifiedFinding[] = [];
    const rejectedFindings: RejectedFinding[] = [];

    for (const v of res.data.verifiedFindings) {
      const base = findingById.get(v.id);
      if (!base || seenIds.has(v.id)) continue;
      seenIds.add(v.id);
      verifiedFindings.push({
        ...base,
        severity: v.severity ?? base.severity,
        confidence: Math.max(0, Math.min(100, Math.round(v.confidence))),
        verificationNote: v.verificationNote,
        exploitability: v.exploitability,
      });
    }

    for (const r of res.data.rejectedFindings) {
      const base = findingById.get(r.id);
      if (!base || seenIds.has(r.id)) continue;
      seenIds.add(r.id);
      rejectedFindings.push({
        id: base.id,
        title: base.title,
        file: base.file,
        reasonRejected: r.reasonRejected,
      });
    }

    // Ensure no input finding is silently dropped if omitted by the model
    for (const base of req.findings) {
      if (seenIds.has(base.id)) continue;
      const rejectionReason = isLikelyFalsePositive(base, req.files);
      if (rejectionReason) {
        rejectedFindings.push({
          id: base.id,
          title: base.title,
          file: base.file,
          reasonRejected: rejectionReason,
        });
      } else {
        verifiedFindings.push({
          ...base,
          confidence: base.source === "osv" ? 95 : base.source === "static" ? 85 : 75,
          verificationNote: `Confirmed present in ${base.file} via ${base.source} evidence.`,
          exploitability:
            base.severity === "critical"
              ? "high"
              : base.severity === "high"
                ? "medium"
                : "low",
        });
      }
    }

    const verified = verifiedFindings.sort(
      (a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity]
    );

    return {
      verifiedFindings: verified,
      rejectedFindings,
      trace: buildTrace(
        "verify",
        "Agent 3 — Red Team Verifier",
        res.usedFallbackModel ? "fallback" : "ok",
        Date.now() - startedAt,
        `Verified ${verified.length} findings and rejected ${rejectedFindings.length} false positive(s).`,
        res.modelUsed
      ),
    };
  } catch (err) {
    const fallback = deterministicVerifyFallback(req);
    const reason = err instanceof Error ? err.message : "LLM unavailable";
    return {
      ...fallback,
      trace: buildTrace(
        "verify",
        "Agent 3 — Red Team Verifier",
        "fallback",
        Date.now() - startedAt,
        `Used deterministic verifier fallback (${reason}): ${fallback.verifiedFindings.length} verified, ${fallback.rejectedFindings.length} rejected.`,
        "deterministic-fallback"
      ),
    };
  }
}

/* -------------------------------------------------------------------------- */
/* Agent 4: Patch Architect & Security Posture Scoring                        */
/* -------------------------------------------------------------------------- */

function buildFallbackPatch(finding: VerifiedFinding): PatchSnippet | undefined {
  if (!finding.evidence) return undefined;
  const before = finding.evidence;
  let after = before;
  let explanation = `Harden ${finding.file} to remediate ${finding.title}.`;

  if (finding.category === "secrets") {
    after = `// Removed hardcoded literal — load from validated runtime secret\nconst secret = process.env.APP_SECRET;\nif (!secret) throw new Error("Missing required secret");`;
    explanation = "Remove hardcoded credential fallback and fail closed when env secret is absent.";
  } else if (finding.file.toLowerCase().includes("dockerfile")) {
    after = `${before}\nRUN addgroup -S appgroup && adduser -S appuser -G appgroup\nUSER appuser`;
    explanation = "Run container workload as an explicit non-root user (least privilege).";
  } else if (finding.category === "supply-chain") {
    after = `// Upgrade affected package to patched release (${finding.cweOrCve ?? "OSV advisory"})`;
    explanation = "Bump dependency version to the non-vulnerable release and regenerate lockfile.";
  } else {
    return undefined;
  }

  return {
    file: finding.file,
    before,
    after,
    unifiedDiff: buildUnifiedDiff(finding.file, before, after),
    explanation,
  };
}

function buildMarkdownReport(
  req: RemediateRequest,
  posture: SecurityPosture,
  findings: RemediatedFinding[]
): string {
  const lines: string[] = [
    `# PatchGuard Security Audit — ${req.repoName}`,
    "",
    `**Posture Score:** ${posture.score}/100 (Grade **${posture.grade}**)`,
    `**Counts:** ${posture.counts.critical} Critical · ${posture.counts.high} High · ${posture.counts.medium} Medium · ${posture.counts.low} Low`,
    "",
    `## Executive Summary`,
    posture.summary,
    "",
    `## Top Remediation Priorities`,
    ...posture.topPriorities.map((p, idx) => `${idx + 1}. ${p}`),
    "",
    `## Verified Findings (${findings.length})`,
  ];

  if (findings.length === 0) {
    lines.push("No exploitable vulnerabilities were confirmed in the scanned scope.");
  } else {
    for (const f of findings) {
      lines.push(
        `### [${f.severity.toUpperCase()}] ${f.title}`,
        `- **File:** \`${f.file}\`${f.lineRange ? ` (lines ${f.lineRange})` : ""}`,
        `- **Category:** ${f.category} · **Confidence:** ${f.confidence}% · **Exploitability:** ${f.exploitability}${f.cweOrCve ? ` · **Ref:** ${f.cweOrCve}` : ""}`,
        `- **Verification:** ${f.verificationNote}`,
        `- **Remediation Steps:**`,
        ...f.remediationSteps.map((s) => `  - ${s}`)
      );
      if (f.patch) {
        lines.push("", "```diff", f.patch.unifiedDiff, "```");
      }
      lines.push("");
    }
  }

  if (req.rejectedFindings.length > 0) {
    lines.push(`## Rejected False Positives (${req.rejectedFindings.length})`);
    for (const r of req.rejectedFindings) {
      lines.push(`- **${r.title}** (\`${r.file}\`): ${r.reasonRejected}`);
    }
  }

  return lines.join("\n");
}

function deterministicRemediateFallback(req: RemediateRequest): Omit<RemediateResponse, "trace"> {
  const findings: RemediatedFinding[] = req.verifiedFindings.map((vf) => ({
    ...vf,
    remediationSteps: [
      `Inspect ${vf.file}${vf.lineRange ? ` around lines ${vf.lineRange}` : ""} and remove unsafe pattern.`,
      "Apply least-privilege / input validation or upgrade affected dependency.",
      "Add an automated regression check in CI to prevent reintroduction.",
    ],
    patch: buildFallbackPatch(vf),
  }));

  const summary =
    findings.length === 0
      ? `No confirmed vulnerabilities detected in ${req.repoName}. Maintain automated dependency and IaC checks.`
      : `${req.repoName} exhibits ${findings.length} verified security finding(s) across ${req.triage.stack.join(", ")}. Prioritize critical and high-severity patches immediately.`;

  const posture = computeSecurityPosture(
    req.verifiedFindings,
    summary,
    findings.slice(0, 3).map((f) => `${f.title} (${f.file})`)
  );

  return {
    posture,
    findings,
    markdownReport: buildMarkdownReport(req, posture, findings),
  };
}

export async function runRemediateAgent(
  req: RemediateRequest
): Promise<RemediateResponse> {
  const startedAt = Date.now();

  if (req.verifiedFindings.length === 0) {
    const cleanPosture = computeSecurityPosture(
      [],
      `Clean scan: zero verified vulnerabilities across ${req.repoName}.`,
      ["Keep dependencies pinned and monitor OSV.dev advisories in CI."]
    );
    return {
      posture: cleanPosture,
      findings: [],
      markdownReport: buildMarkdownReport(req, cleanPosture, []),
      trace: buildTrace(
        "remediate",
        "Agent 4 — Patch Architect",
        "ok",
        Date.now() - startedAt,
        `Posture Score ${cleanPosture.score}/100 (Grade ${cleanPosture.grade}); no patches required.`,
        undefined
      ),
    };
  }

  const systemPrompt = `${ANTI_INJECTION_SYSTEM_DIRECTIVE}

You are Agent 4 (Patch Architect & SecOps Reporter) in PatchGuard.
For each verified finding, generate 2-3 concise remediation steps and a MINIMAL, drop-in code/config patch ("before", "after", "explanation") grounded in the exact file contents. Do NOT include unifiedDiff (server computes it deterministically from before/after).
Respond strictly as JSON:
{
  "summary": "2-sentence executive posture summary",
  "topPriorities": ["human-readable remediation action 1", "action 2", "action 3"],
  "remediations": [
    {
      "findingId": "exact id from verifiedFindings",
      "remediationSteps": ["step 1", "step 2"],
      "patch": {
        "file": "exact/path",
        "before": "original vulnerable snippet",
        "after": "minimal patched snippet",
        "explanation": "why this patch fixes the root cause"
      }
    }
  ]
}`;

  const verifiedPaths = Array.from(
    new Set(req.verifiedFindings.map((f) => f.file))
  );
  const filesForRemediate = req.files.filter((f) =>
    verifiedPaths.includes(f.path)
  );

  const userPrompt = `Repository: ${req.repoName}
Stack: ${req.triage.stack.join(", ")}
Verified Findings (${req.verifiedFindings.length}):
${JSON.stringify(
  req.verifiedFindings.slice(0, 10).map((f) => ({
    id: f.id,
    title: f.title,
    severity: f.severity,
    category: f.category,
    file: f.file,
    lineRange: f.lineRange,
    evidence: f.evidence.slice(0, 160),
    cweOrCve: f.cweOrCve,
  }))
)}

Relevant Source Files:
${formatFilesContext(
  filesForRemediate.length > 0 ? filesForRemediate : req.files.slice(0, 3),
  6_500,
  2_000,
  { priorityPaths: verifiedPaths }
)}`;

  try {
    const res = await callGroqStructured({
      systemPrompt,
      userPrompt,
      schema: RemediateModelOutputSchema,
      temperature: 0.15,
      maxTokens: 1700,
    });

    const remMap = new Map(
      res.data.remediations.map((item) => [item.findingId, item])
    );

    const remediatedFindings: RemediatedFinding[] = req.verifiedFindings.map(
      (vf) => {
        const match = remMap.get(vf.id);
        const rawPatch = match?.patch;
        let patch: PatchSnippet | undefined;
        if (rawPatch) {
          const unifiedDiff =
            rawPatch.unifiedDiff &&
            rawPatch.unifiedDiff.includes("---") &&
            rawPatch.unifiedDiff.includes("+++")
              ? rawPatch.unifiedDiff
              : buildUnifiedDiff(rawPatch.file, rawPatch.before, rawPatch.after);
          patch = {
            file: rawPatch.file,
            before: rawPatch.before,
            after: rawPatch.after,
            unifiedDiff,
            explanation: rawPatch.explanation,
          };
        }
        return {
          ...vf,
          remediationSteps: match?.remediationSteps ?? [
            `Remediate ${vf.title} in ${vf.file}.`,
            "Verify fix with unit tests and static analysis.",
          ],
          patch: patch ?? buildFallbackPatch(vf),
        };
      }
    );

    const findingById = new Map(
      req.verifiedFindings.map((vf) => [vf.id, vf])
    );
    const normalizedPriorities = res.data.topPriorities.map((item) => {
      const matched = findingById.get(item.trim());
      return matched
        ? `[${matched.severity.toUpperCase()}] ${matched.title} (${matched.file})`
        : item;
    });

    const posture = computeSecurityPosture(
      req.verifiedFindings,
      res.data.summary,
      normalizedPriorities
    );

    return {
      posture,
      findings: remediatedFindings,
      markdownReport: buildMarkdownReport(req, posture, remediatedFindings),
      trace: buildTrace(
        "remediate",
        "Agent 4 — Patch Architect",
        res.usedFallbackModel ? "fallback" : "ok",
        Date.now() - startedAt,
        `Scored ${posture.score}/100 (Grade ${posture.grade}) and generated ${remediatedFindings.filter((f) => f.patch).length} minimal patches.`,
        res.modelUsed
      ),
    };
  } catch (err) {
    const fallback = deterministicRemediateFallback(req);
    const reason = err instanceof Error ? err.message : "LLM unavailable";
    return {
      ...fallback,
      trace: buildTrace(
        "remediate",
        "Agent 4 — Patch Architect",
        "fallback",
        Date.now() - startedAt,
        `Used deterministic patch fallback (${reason}): Posture ${fallback.posture.score}/100 (Grade ${fallback.posture.grade}).`,
        "deterministic-fallback"
      ),
    };
  }
}
