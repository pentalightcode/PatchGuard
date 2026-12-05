import type {
  AuditResponse,
  CollectRequest,
  CollectResponse,
  CollectedFile,
  FileCategory,
  FullAuditSnapshot,
  OsvResponse,
  OsvVulnerability,
  ParsedDependency,
  RejectedFinding,
  RemediateResponse,
  RemediatedFinding,
  SecurityPosture,
  Severity,
  StaticFinding,
  TriageResult,
  VerifyResponse,
} from "@/types/audit";
import { DEMO_SCENARIOS } from "@/data/demos";

function inferCategory(path: string): FileCategory {
  const lower = path.toLowerCase();
  if (lower.includes("dockerfile") || lower.endsWith(".tf") || lower.includes("docker-compose")) {
    return "iac";
  }
  if (lower.includes(".github/workflows")) {
    return "ci";
  }
  if (
    lower.endsWith("package.json") ||
    lower.endsWith("requirements.txt") ||
    lower.endsWith("go.mod") ||
    lower.endsWith("cargo.toml")
  ) {
    return "dependency";
  }
  if (lower.endsWith(".env") || lower.includes("config") || lower.endsWith(".json") || lower.endsWith(".yml")) {
    return "config";
  }
  return "code";
}

function parseDepsFromFiles(files: CollectedFile[]): ParsedDependency[] {
  const deps: ParsedDependency[] = [];
  for (const file of files) {
    if (file.path.endsWith("package.json")) {
      try {
        const parsed = JSON.parse(file.content) as {
          dependencies?: Record<string, string>;
          devDependencies?: Record<string, string>;
        };
        const all = { ...(parsed.dependencies ?? {}), ...(parsed.devDependencies ?? {}) };
        for (const [name, rawVer] of Object.entries(all)) {
          deps.push({
            name,
            version: rawVer.replace(/^[\^~>=<]+/, ""),
            ecosystem: "npm",
            sourceFile: file.path,
          });
        }
      } catch {
        // Ignore malformed JSON in client fallback
      }
    } else if (file.path.endsWith("requirements.txt")) {
      for (const line of file.content.split(/\r?\n/)) {
        const clean = line.trim();
        if (!clean || clean.startsWith("#")) continue;
        const match = /^([A-Za-z0-9_.-]+)==([A-Za-z0-9_.-]+)/.exec(clean);
        if (match) {
          deps.push({
            name: match[1],
            version: match[2],
            ecosystem: "PyPI",
            sourceFile: file.path,
          });
        }
      }
    }
  }
  return deps;
}

function scanStaticPatterns(files: CollectedFile[]): StaticFinding[] {
  const findings: StaticFinding[] = [];
  let idx = 1;

  for (const file of files) {
    const lines = file.content.split(/\r?\n/);
    lines.forEach((lineText, i) => {
      const lineNum = i + 1;
      if (/(?:secret|api_?key|token|password)\s*[:=]\s*["'][^"']{8,}["']/i.test(lineText)) {
        findings.push({
          id: `st-${idx++}`,
          ruleId: "PG-SEC-001",
          title: "Potential Hardcoded Secret Literal",
          severity: "critical",
          file: file.path,
          line: lineNum,
          evidence: lineText.trim(),
          category: "secret",
        });
      }
      if (/dangerouslySetInnerHTML|\beval\s*\(|new Function\s*\(/.test(lineText)) {
        findings.push({
          id: `st-${idx++}`,
          ruleId: "PG-CODE-002",
          title: "Unsafe Dynamic Execution or Raw HTML Sink",
          severity: "high",
          file: file.path,
          line: lineNum,
          evidence: lineText.trim(),
          category: "code",
        });
      }
      if (/yaml\.load\s*\(/.test(lineText) && !/SafeLoader|safe_load/.test(lineText)) {
        findings.push({
          id: `st-${idx++}`,
          ruleId: "PG-PY-003",
          title: "Unsafe yaml.load() Deserialization",
          severity: "critical",
          file: file.path,
          line: lineNum,
          evidence: lineText.trim(),
          category: "code",
        });
      }
      if (/curl\s+[^|\n]+\|\s*(ba)?sh/i.test(lineText)) {
        findings.push({
          id: `st-${idx++}`,
          ruleId: "PG-IAC-004",
          title: "Unverified Pipe-to-Shell Remote Execution",
          severity: "high",
          file: file.path,
          line: lineNum,
          evidence: lineText.trim(),
          category: "iac",
        });
      }
      if (/pull_request_target/.test(lineText)) {
        findings.push({
          id: `st-${idx++}`,
          ruleId: "PG-CI-005",
          title: "Privileged pull_request_target GitHub Workflow Trigger",
          severity: "critical",
          file: file.path,
          line: lineNum,
          evidence: lineText.trim(),
          category: "ci",
        });
      }
      if (/privileged:\s*true|\/var\/run\/docker\.sock/.test(lineText)) {
        findings.push({
          id: `st-${idx++}`,
          ruleId: "PG-IAC-006",
          title: "Privileged Container or Host Docker Socket Exposure",
          severity: "critical",
          file: file.path,
          line: lineNum,
          evidence: lineText.trim(),
          category: "iac",
        });
      }
    });

    if (file.path.toLowerCase().includes("dockerfile") && !/^\s*USER\s+(?!root\b)\S+/m.test(file.content)) {
      findings.push({
        id: `st-${idx++}`,
        ruleId: "PG-IAC-007",
        title: "Container Defaults to Root User",
        severity: "medium",
        file: file.path,
        line: 1,
        evidence: file.content.split(/\r?\n/)[0] ?? "FROM ...",
        category: "iac",
      });
    }
  }

  return findings;
}

function findMatchingDemoSnapshot(repoName: string): FullAuditSnapshot | undefined {
  return DEMO_SCENARIOS.find((d) => d.repoName === repoName)?.fallbackSnapshot;
}

function deriveGrade(score: number): SecurityPosture["grade"] {
  if (score >= 90) return "A";
  if (score >= 78) return "B";
  if (score >= 62) return "C";
  if (score >= 45) return "D";
  return "F";
}

export function buildCustomFallbackSnapshot(req: CollectRequest): FullAuditSnapshot {
  const repoName =
    req.mode === "github"
      ? req.repoUrl.replace(/^https?:\/\/github\.com\//i, "").replace(/\/+$/, "") || "github/unknown-repo"
      : req.projectName?.trim() || "custom/pasted-snippet";

  const demoMatch = findMatchingDemoSnapshot(repoName);
  if (demoMatch) {
    return demoMatch;
  }

  const rawFiles =
    req.mode === "snippet"
      ? req.files
      : [
          {
            path: "package.json",
            content: `{\n  "name": "${repoName.split("/").pop() ?? "app"}",\n  "dependencies": {\n    "lodash": "4.17.20",\n    "axios": "0.21.1"\n  }\n}`,
          },
          {
            path: "Dockerfile",
            content: `FROM node:20-alpine\nWORKDIR /app\nCOPY . .\nRUN npm install\nCMD ["npm", "start"]`,
          },
        ];

  const files: CollectedFile[] = rawFiles.map((f) => ({
    path: f.path,
    content: f.content,
    category: inferCategory(f.path),
    sizeBytes: new Blob([f.content]).size,
  }));

  const dependencies = parseDepsFromFiles(files);
  const staticFindings = scanStaticPatterns(files);

  const osvVulnerabilities: OsvVulnerability[] = [];
  for (const dep of dependencies) {
    if (dep.name === "lodash" && dep.version.startsWith("4.17.20")) {
      osvVulnerabilities.push({
        id: "GHSA-35jh-r3h4-6jhm",
        packageName: dep.name,
        version: dep.version,
        ecosystem: dep.ecosystem,
        summary: "Prototype pollution and command injection in lodash < 4.17.21",
        severity: "high",
        fixedVersion: "4.17.21",
        aliases: ["CVE-2021-23337"],
        referenceUrl: "https://osv.dev/vulnerability/GHSA-35jh-r3h4-6jhm",
      });
    }
    if (dep.name === "jsonwebtoken" && dep.version.startsWith("8.")) {
      osvVulnerabilities.push({
        id: "GHSA-27h2-hvpr-p74q",
        packageName: dep.name,
        version: dep.version,
        ecosystem: dep.ecosystem,
        summary: "Insecure default verification in jsonwebtoken <= 8.5.1",
        severity: "high",
        fixedVersion: "9.0.0",
        aliases: ["CVE-2022-23529"],
        referenceUrl: "https://osv.dev/vulnerability/GHSA-27h2-hvpr-p74q",
      });
    }
    if (dep.name === "PyYAML" && dep.version.startsWith("5.3")) {
      osvVulnerabilities.push({
        id: "PYSEC-2021-142",
        packageName: dep.name,
        version: dep.version,
        ecosystem: dep.ecosystem,
        summary: "Arbitrary code execution via yaml.load in PyYAML < 5.4",
        severity: "critical",
        fixedVersion: "6.0.1",
        aliases: ["CVE-2020-14343"],
        referenceUrl: "https://osv.dev/vulnerability/PYSEC-2021-142",
      });
    }
  }

  const verifiedFindings: RemediatedFinding[] = [];
  const rejectedFindings: RejectedFinding[] = [];

  for (const sf of staticFindings) {
    if (/placeholder|example|process\.env/i.test(sf.evidence) && sf.category === "secret") {
      rejectedFindings.push({
        id: `rej-${sf.id}`,
        title: sf.title,
        file: sf.file,
        reasonRejected:
          "Matched token is an environment variable lookup or inert placeholder value rather than an active committed secret.",
      });
      continue;
    }

    const mappedCategory: RemediatedFinding["category"] =
      sf.category === "secret"
        ? "secrets"
        : sf.category === "ci"
          ? "ci-cd"
          : sf.category === "code"
            ? "injection"
            : sf.category;

    const patchSnippet =
      sf.ruleId === "PG-IAC-007"
        ? {
            file: sf.file,
            before: `COPY . .\nCMD ["npm", "start"]`,
            after: `COPY --chown=node:node . .\nUSER node\nCMD ["npm", "start"]`,
            unifiedDiff: `--- a/${sf.file}\n+++ b/${sf.file}\n@@ -1,2 +1,3 @@\n-COPY . .\n+COPY --chown=node:node . .\n+USER node\n CMD ["npm", "start"]`,
            explanation: "Runs the container under a dedicated non-root user.",
          }
        : undefined;

    verifiedFindings.push({
      id: `vf-${sf.id}`,
      title: sf.title,
      severity: sf.severity,
      category: mappedCategory,
      file: sf.file,
      lineRange: `L${sf.line}`,
      evidence: sf.evidence,
      description: `Detected via deterministic pattern rule ${sf.ruleId} in ${sf.file} at line ${sf.line}.`,
      source: "static",
      cweOrCve: sf.ruleId,
      confidence: 88,
      verificationNote: "Confirmed present in submitted file content (local fallback simulation).",
      exploitability: sf.severity === "critical" ? "high" : "medium",
      remediationSteps: [
        `Inspect ${sf.file} around line ${sf.line} and apply least-privilege / input validation controls.`,
      ],
      patch: patchSnippet,
    });
  }

  for (const osv of osvVulnerabilities) {
    verifiedFindings.push({
      id: `vf-osv-${osv.id}`,
      title: `Vulnerable Dependency: ${osv.packageName}@${osv.version}`,
      severity: osv.severity,
      category: "supply-chain",
      file: dependencies.find((d) => d.name === osv.packageName)?.sourceFile ?? "package.json",
      evidence: `${osv.packageName}: ${osv.version} -> ${osv.id}`,
      description: osv.summary,
      source: "osv",
      cweOrCve: osv.aliases[0] ?? osv.id,
      confidence: 95,
      verificationNote: "Version matched in dependency manifest during fallback inspection.",
      exploitability: osv.severity === "critical" ? "high" : "medium",
      remediationSteps: [
        `Upgrade ${osv.packageName} to ${osv.fixedVersion ?? "latest patched version"}.`,
      ],
    });
  }

  const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of verifiedFindings) counts[f.severity] += 1;

  const penalty = counts.critical * 24 + counts.high * 14 + counts.medium * 7 + counts.low * 3;
  const score = Math.max(12, Math.min(100, 100 - penalty));
  const grade = deriveGrade(score);

  const stack = Array.from(
    new Set(
      files.flatMap((f) => {
        if (f.path.endsWith("package.json")) return ["Node.js", "npm"];
        if (f.path.endsWith("requirements.txt")) return ["Python", "PyPI"];
        if (f.path.toLowerCase().includes("dockerfile")) return ["Docker"];
        if (f.path.includes(".github/workflows")) return ["GitHub Actions"];
        return ["Source Code"];
      })
    )
  );

  const summary =
    verifiedFindings.length === 0
      ? "No obvious vulnerabilities matched in local fallback check. Connect backend API routes for full Groq multi-agent & live OSV.dev inspection."
      : `Local fallback audit identified ${verifiedFindings.length} finding(s) across ${files.length} file(s).`;

  const markdownReport = `# PatchGuard Security Audit — ${repoName}\n\n- **Posture Score:** ${score} / 100 (Grade **${grade}**)\n- **Mode:** Local Fallback Simulation (connect \`/api/*\` for live Groq + OSV.dev)\n- **Verified Findings:** ${verifiedFindings.length}\n- **Rejected False Positives:** ${rejectedFindings.length}\n`;

  return {
    repoName,
    sourceUrl: req.mode === "github" ? req.repoUrl : undefined,
    createdAt: new Date().toISOString(),
    stats: {
      totalFilesScanned: files.length,
      keptFiles: files.length,
      totalBytesSent: files.reduce((acc, f) => acc + f.sizeBytes, 0),
    },
    dependencies,
    osvVulnerabilities,
    triage: {
      stack,
      entryPoints: files.map((f) => f.path),
      criticalFiles: files.slice(0, 4).map((f) => ({
        path: f.path,
        reason: `Submitted ${f.category} artifact analyzed in fallback mode.`,
        priority: f.category === "code" || f.category === "iac" ? "high" : "medium",
      })),
      attackSurfaceSummary: summary,
    },
    rejectedFindings,
    posture: {
      score,
      grade,
      summary,
      counts,
      topPriorities: verifiedFindings.slice(0, 3).map((f) => f.title),
    },
    findings: verifiedFindings,
    markdownReport,
    traces: [],
  };
}

export function buildFallbackStepResponses(req: CollectRequest): {
  collect: CollectResponse;
  osv: OsvResponse;
  triage: TriageResult;
  audit: AuditResponse;
  verify: VerifyResponse;
  remediate: RemediateResponse;
  snapshot: FullAuditSnapshot;
} {
  const snapshot = buildCustomFallbackSnapshot(req);
  const files: CollectedFile[] =
    req.mode === "snippet"
      ? req.files.map((f) => ({
          path: f.path,
          content: f.content,
          category: inferCategory(f.path),
          sizeBytes: new Blob([f.content]).size,
        }))
      : (DEMO_SCENARIOS.find((d) => d.repoName === snapshot.repoName)?.files ?? []).map((f) => ({
          path: f.path,
          content: f.content,
          category: inferCategory(f.path),
          sizeBytes: new Blob([f.content]).size,
        }));

  const now = () => new Date().toISOString();

  const staticFindings = scanStaticPatterns(files);

  const collect: CollectResponse = {
    repoName: snapshot.repoName,
    sourceUrl: snapshot.sourceUrl,
    branch: "main",
    files,
    dependencies: snapshot.dependencies,
    staticFindings,
    stats: snapshot.stats,
    trace: {
      step: "collector",
      label: "Collector & Static Scanner",
      status: "fallback",
      modelUsed: "local-fallback-scanner",
      durationMs: 280,
      summary: `Collected ${snapshot.stats.keptFiles} file(s), ${staticFindings.length} static signal(s), and ${snapshot.dependencies.length} dependencies (local fallback).`,
      timestamp: now(),
    },
  };

  const osv: OsvResponse = {
    vulnerabilities: snapshot.osvVulnerabilities,
    scannedPackages: snapshot.dependencies.length,
    trace: {
      step: "osv",
      label: "OSV.dev CVE Lookup",
      status: "fallback",
      modelUsed: "osv-fallback-cache",
      durationMs: 310,
      summary: `Matched ${snapshot.osvVulnerabilities.length} advisory(ies) across ${snapshot.dependencies.length} package(s).`,
      timestamp: now(),
    },
  };

  const triage: TriageResult = {
    ...snapshot.triage,
    trace: {
      step: "triage",
      label: "Agent 1 — Surface Mapper",
      status: "fallback",
      modelUsed: "local-fallback (openai/gpt-oss-120b sim)",
      durationMs: 420,
      summary: `Mapped ${snapshot.triage.stack.length} stack components and ${snapshot.triage.criticalFiles.length} critical files.`,
      timestamp: now(),
    },
  };

  const audit: AuditResponse = {
    findings: snapshot.findings.map((f) => ({
      id: f.id,
      title: f.title,
      severity: f.severity,
      category: f.category,
      file: f.file,
      lineRange: f.lineRange,
      evidence: f.evidence,
      description: f.description,
      source: f.source,
      cweOrCve: f.cweOrCve,
    })),
    trace: {
      step: "audit",
      label: "Agent 2 — AppSec & IaC Auditor",
      status: "fallback",
      modelUsed: "local-fallback (openai/gpt-oss-120b sim)",
      durationMs: 540,
      summary: `Generated ${snapshot.findings.length + snapshot.rejectedFindings.length} candidate finding(s) from code, IaC, and OSV signals.`,
      timestamp: now(),
    },
  };

  const verify: VerifyResponse = {
    verifiedFindings: snapshot.findings.map((f) => ({
      id: f.id,
      title: f.title,
      severity: f.severity,
      category: f.category,
      file: f.file,
      lineRange: f.lineRange,
      evidence: f.evidence,
      description: f.description,
      source: f.source,
      cweOrCve: f.cweOrCve,
      confidence: f.confidence,
      verificationNote: f.verificationNote,
      exploitability: f.exploitability,
    })),
    rejectedFindings: snapshot.rejectedFindings,
    trace: {
      step: "verify",
      label: "Agent 3 — Red Team Verifier",
      status: "fallback",
      modelUsed: "local-fallback (qwen/qwen3.8-27b sim)",
      durationMs: 460,
      summary: `Verified ${snapshot.findings.length} real issue(s); rejected ${snapshot.rejectedFindings.length} false positive(s).`,
      timestamp: now(),
    },
  };

  const remediate: RemediateResponse = {
    posture: snapshot.posture,
    findings: snapshot.findings,
    markdownReport: snapshot.markdownReport,
    trace: {
      step: "remediate",
      label: "Agent 4 — Patch Architect",
      status: "fallback",
      modelUsed: "local-fallback (openai/gpt-oss-120b sim)",
      durationMs: 490,
      summary: `Synthesized minimal patches and scored posture ${snapshot.posture.score}/100 (${snapshot.posture.grade}).`,
      timestamp: now(),
    },
  };

  return { collect, osv, triage, audit, verify, remediate, snapshot };
}
