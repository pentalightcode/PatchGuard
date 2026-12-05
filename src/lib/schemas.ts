import { z } from "zod";

export const SeveritySchema = z.enum(["critical", "high", "medium", "low"]);

export const FileCategorySchema = z.enum([
  "dependency",
  "iac",
  "ci",
  "code",
  "config",
]);

export const FindingCategorySchema = z.enum([
  "supply-chain",
  "iac",
  "ci-cd",
  "auth",
  "injection",
  "secrets",
  "misconfig",
]);

export const CollectedFileSchema = z.object({
  path: z.string().min(1).max(260),
  content: z.string().max(150_000),
  category: FileCategorySchema,
  truncated: z.boolean().optional(),
  sizeBytes: z.number().int().nonnegative(),
});

export const ParsedDependencySchema = z.object({
  name: z.string().min(1).max(200),
  version: z.string().min(1).max(100),
  ecosystem: z.enum(["npm", "PyPI", "Go", "crates.io"]),
  sourceFile: z.string().min(1).max(260),
});

export const StaticFindingSchema = z.object({
  id: z.string().min(1).max(80),
  ruleId: z.string().min(1).max(60),
  title: z.string().min(1).max(240),
  severity: SeveritySchema,
  file: z.string().min(1).max(260),
  line: z.number().int().positive(),
  evidence: z.string().max(1000),
  category: z.enum(["secret", "iac", "ci", "code", "supply-chain"]),
});

export const OsvVulnerabilitySchema = z.object({
  id: z.string().min(1).max(80),
  packageName: z.string().min(1).max(200),
  version: z.string().min(1).max(100),
  ecosystem: z.string().min(1).max(40),
  summary: z.string().max(1000),
  severity: SeveritySchema,
  fixedVersion: z.string().max(100).optional(),
  aliases: z.array(z.string().max(80)).max(30),
  referenceUrl: z.string().max(400).optional(),
});

export const CollectRequestSchema = z.discriminatedUnion("mode", [
  z.object({
    mode: z.literal("github"),
    repoUrl: z.string().min(1).max(300),
  }),
  z.object({
    mode: z.literal("snippet"),
    projectName: z.string().max(120).optional(),
    files: z
      .array(
        z.object({
          path: z.string().min(1).max(260),
          content: z.string().max(150_000),
        })
      )
      .min(1)
      .max(25),
  }),
]);

export const OsvRequestSchema = z.object({
  dependencies: z.array(ParsedDependencySchema).max(200),
});

export const CriticalFileRankSchema = z.object({
  path: z.string().min(1).max(260),
  reason: z.string().min(1).max(400),
  priority: z.enum(["high", "medium", "low"]),
});

export const TriageCoreSchema = z.object({
  stack: z.array(z.string().min(1).max(80)).max(20),
  entryPoints: z.array(z.string().min(1).max(180)).max(30),
  criticalFiles: z.array(CriticalFileRankSchema).max(25),
  attackSurfaceSummary: z.string().min(1).max(1500),
});

export const TriageRequestSchema = z.object({
  repoName: z.string().min(1).max(200),
  files: z.array(CollectedFileSchema).min(1).max(30),
  dependencies: z.array(ParsedDependencySchema).max(200),
  staticFindings: z.array(StaticFindingSchema).max(100),
});

export const AuditFindingSchema = z.object({
  id: z.string().min(1).max(100),
  title: z.string().min(1).max(240),
  severity: SeveritySchema,
  category: FindingCategorySchema,
  file: z.string().min(1).max(260),
  lineRange: z.string().max(40).optional(),
  evidence: z.string().min(1).max(1200),
  description: z.string().min(1).max(2000),
  source: z.enum(["osv", "static", "ai-correlated"]),
  cweOrCve: z.string().max(120).optional(),
});

export const AuditRequestSchema = z.object({
  repoName: z.string().min(1).max(200),
  files: z.array(CollectedFileSchema).min(1).max(30),
  triage: TriageCoreSchema,
  staticFindings: z.array(StaticFindingSchema).max(100),
  osvVulnerabilities: z.array(OsvVulnerabilitySchema).max(100),
});

export const AuditModelOutputSchema = z.object({
  findings: z.array(AuditFindingSchema).max(25),
});

export const VerifiedFindingSchema = AuditFindingSchema.extend({
  confidence: z.number().min(0).max(100),
  verificationNote: z.string().min(1).max(1000),
  exploitability: z.enum(["high", "medium", "low"]),
});

export const RejectedFindingSchema = z.object({
  id: z.string().min(1).max(100),
  title: z.string().min(1).max(240),
  file: z.string().min(1).max(260),
  reasonRejected: z.string().min(1).max(800),
});

export const VerifyVerdictItemSchema = z.object({
  id: z.string().min(1).max(100),
  severity: SeveritySchema.optional(),
  confidence: z.number().min(0).max(100),
  verificationNote: z.string().min(1).max(1000),
  exploitability: z.enum(["high", "medium", "low"]),
});

export const VerifyRejectItemSchema = z.object({
  id: z.string().min(1).max(100),
  reasonRejected: z.string().min(1).max(800),
});

export const VerifyRequestSchema = z.object({
  repoName: z.string().min(1).max(200),
  files: z.array(CollectedFileSchema).min(1).max(30),
  findings: z.array(AuditFindingSchema).max(30),
});

export const VerifyModelOutputSchema = z.object({
  verifiedFindings: z.array(VerifyVerdictItemSchema).max(25).default([]),
  rejectedFindings: z.array(VerifyRejectItemSchema).max(25).default([]),
});

export const PatchSnippetSchema = z.object({
  file: z.string().min(1).max(260),
  before: z.string().max(4000),
  after: z.string().max(4000),
  unifiedDiff: z.string().max(6000).optional(),
  explanation: z.string().min(1).max(1000),
});

export const RemediateRequestSchema = z.object({
  repoName: z.string().min(1).max(200),
  files: z.array(CollectedFileSchema).min(1).max(30),
  verifiedFindings: z.array(VerifiedFindingSchema).max(25),
  rejectedFindings: z.array(RejectedFindingSchema).max(25),
  triage: TriageCoreSchema,
});

export const RemediateModelOutputSchema = z.object({
  summary: z.string().min(1).max(1200),
  topPriorities: z.array(z.string().min(1).max(280)).max(8).default([]),
  remediations: z
    .array(
      z.object({
        findingId: z.string().min(1).max(100),
        remediationSteps: z.array(z.string().min(1).max(400)).min(1).max(6),
        patch: PatchSnippetSchema.optional(),
      })
    )
    .max(25)
    .default([]),
});
