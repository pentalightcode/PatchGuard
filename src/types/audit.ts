/**
 * Shared JSON contract between Backend (CLI Agent: src/lib/**, src/app/api/**)
 * and Frontend (IDE Agent: src/app/page.tsx, src/components/**).
 *
 * Do not rename or remove exported fields without updating both sides.
 */

export type Severity = 'critical' | 'high' | 'medium' | 'low';

export type FileCategory = 'dependency' | 'iac' | 'ci' | 'code' | 'config';

export type AgentId =
  | 'collector'
  | 'osv'
  | 'triage'
  | 'audit'
  | 'verify'
  | 'remediate';

export interface AgentTraceStep {
  step: AgentId;
  label: string;
  status: 'ok' | 'fallback' | 'skipped' | 'error';
  modelUsed?: string;
  durationMs: number;
  summary: string;
  timestamp: string;
}

export interface CollectedFile {
  path: string;
  content: string;
  category: FileCategory;
  truncated?: boolean;
  sizeBytes: number;
}

export interface ParsedDependency {
  name: string;
  version: string;
  ecosystem: 'npm' | 'PyPI' | 'Go' | 'crates.io';
  sourceFile: string;
}

export interface StaticFinding {
  id: string;
  ruleId: string;
  title: string;
  severity: Severity;
  file: string;
  line: number;
  evidence: string;
  category: 'secret' | 'iac' | 'ci' | 'code' | 'supply-chain';
}

export interface OsvVulnerability {
  id: string;
  packageName: string;
  version: string;
  ecosystem: string;
  summary: string;
  severity: Severity;
  fixedVersion?: string;
  aliases: string[];
  referenceUrl?: string;
}

/* -------------------------------------------------------------------------- */
/* Step 1: Collect + Deterministic Static Scan                                */
/* -------------------------------------------------------------------------- */

export type CollectRequest =
  | {
      mode: 'github';
      repoUrl: string;
    }
  | {
      mode: 'snippet';
      projectName?: string;
      files: Array<{ path: string; content: string }>;
    };

export interface CollectResponse {
  repoName: string;
  sourceUrl?: string;
  branch?: string;
  files: CollectedFile[];
  dependencies: ParsedDependency[];
  staticFindings: StaticFinding[];
  stats: {
    totalFilesScanned: number;
    keptFiles: number;
    totalBytesSent: number;
  };
  trace: AgentTraceStep;
}

/* -------------------------------------------------------------------------- */
/* Step 2: OSV.dev Supply-Chain CVE Lookup                                    */
/* -------------------------------------------------------------------------- */

export interface OsvRequest {
  dependencies: ParsedDependency[];
}

export interface OsvResponse {
  vulnerabilities: OsvVulnerability[];
  scannedPackages: number;
  trace: AgentTraceStep;
}

/* -------------------------------------------------------------------------- */
/* Step 3: Agent 1 — Attack Surface & Stack Triage                            */
/* -------------------------------------------------------------------------- */

export interface CriticalFileRank {
  path: string;
  reason: string;
  priority: 'high' | 'medium' | 'low';
}

export interface TriageRequest {
  repoName: string;
  files: CollectedFile[];
  dependencies: ParsedDependency[];
  staticFindings: StaticFinding[];
}

export interface TriageResult {
  stack: string[];
  entryPoints: string[];
  criticalFiles: CriticalFileRank[];
  attackSurfaceSummary: string;
  trace: AgentTraceStep;
}

/* -------------------------------------------------------------------------- */
/* Step 4: Agent 2 — AppSec, IaC & Supply-Chain Auditor                       */
/* -------------------------------------------------------------------------- */

export type FindingCategory =
  | 'supply-chain'
  | 'iac'
  | 'ci-cd'
  | 'auth'
  | 'injection'
  | 'secrets'
  | 'misconfig';

export interface AuditFinding {
  id: string;
  title: string;
  severity: Severity;
  category: FindingCategory;
  file: string;
  lineRange?: string;
  evidence: string;
  description: string;
  source: 'osv' | 'static' | 'ai-correlated';
  cweOrCve?: string;
}

export interface AuditRequest {
  repoName: string;
  files: CollectedFile[];
  triage: Omit<TriageResult, 'trace'>;
  staticFindings: StaticFinding[];
  osvVulnerabilities: OsvVulnerability[];
}

export interface AuditResponse {
  findings: AuditFinding[];
  trace: AgentTraceStep;
}

/* -------------------------------------------------------------------------- */
/* Step 5: Agent 3 — Red Team Verifier (Anti-False-Positive Gate)             */
/* -------------------------------------------------------------------------- */

export interface VerifiedFinding extends AuditFinding {
  confidence: number; // 0-100
  verificationNote: string;
  exploitability: 'high' | 'medium' | 'low';
}

export interface RejectedFinding {
  id: string;
  title: string;
  file: string;
  reasonRejected: string;
}

export interface VerifyRequest {
  repoName: string;
  files: CollectedFile[];
  findings: AuditFinding[];
}

export interface VerifyResponse {
  verifiedFindings: VerifiedFinding[];
  rejectedFindings: RejectedFinding[];
  trace: AgentTraceStep;
}

/* -------------------------------------------------------------------------- */
/* Step 6: Agent 4 — Patch Architect & Posture Scoring                        */
/* -------------------------------------------------------------------------- */

export interface PatchSnippet {
  file: string;
  before: string;
  after: string;
  unifiedDiff: string;
  explanation: string;
}

export interface RemediatedFinding extends VerifiedFinding {
  remediationSteps: string[];
  patch?: PatchSnippet;
}

export interface SecurityPosture {
  score: number; // 0-100 (100 = cleanest)
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  summary: string;
  counts: Record<Severity, number>;
  topPriorities: string[];
}

export interface RemediateRequest {
  repoName: string;
  files: CollectedFile[];
  verifiedFindings: VerifiedFinding[];
  rejectedFindings: RejectedFinding[];
  triage: Omit<TriageResult, 'trace'>;
}

export interface RemediateResponse {
  posture: SecurityPosture;
  findings: RemediatedFinding[];
  markdownReport: string;
  trace: AgentTraceStep;
}

/* -------------------------------------------------------------------------- */
/* Complete Snapshot & One-Click Demos                                        */
/* -------------------------------------------------------------------------- */

export interface FullAuditSnapshot {
  repoName: string;
  sourceUrl?: string;
  createdAt: string;
  stats: CollectResponse['stats'];
  dependencies: ParsedDependency[];
  osvVulnerabilities: OsvVulnerability[];
  triage: Omit<TriageResult, 'trace'>;
  rejectedFindings: RejectedFinding[];
  posture: SecurityPosture;
  findings: RemediatedFinding[];
  markdownReport: string;
  traces: AgentTraceStep[];
}

export interface DemoScenario {
  id: string;
  title: string;
  subtitle: string;
  badge: string;
  repoName: string;
  files: Array<{ path: string; content: string }>;
  fallbackSnapshot: FullAuditSnapshot;
}
