import test from "node:test";
import assert from "node:assert/strict";
import {
  buildUnifiedDiff,
  computeSecurityPosture,
  runAuditAgent,
  runRemediateAgent,
  runTriageAgent,
  runVerifyAgent,
} from "@/lib/agents";
import { collectAndScan } from "@/lib/collector";
import { extractJsonObject } from "@/lib/groq";
import { DEMO_SCENARIOS } from "@/data/demos";

test("extractJsonObject strips <think> tags and markdown fences", () => {
  const raw = `<think>internal reasoning</think>\n\`\`\`json\n{"ok":true,"count":3}\n\`\`\``;
  const parsed = extractJsonObject(raw) as { ok: boolean; count: number };
  assert.equal(parsed.ok, true);
  assert.equal(parsed.count, 3);
});

test("computeSecurityPosture calculates deterministic score, grade, and counts", () => {
  const clean = computeSecurityPosture([], "All clear", []);
  assert.equal(clean.score, 100);
  assert.equal(clean.grade, "A");

  const risky = computeSecurityPosture(
    [
      {
        id: "1",
        title: "Hardcoded Secret",
        severity: "critical",
        category: "secrets",
        file: "a.ts",
        evidence: "secret='123'",
        description: "desc",
        source: "static",
        confidence: 95,
        verificationNote: "ok",
        exploitability: "high",
      },
      {
        id: "2",
        title: "SSRF",
        severity: "high",
        category: "misconfig",
        file: "b.ts",
        evidence: "fetch(url)",
        description: "desc",
        source: "static",
        confidence: 90,
        verificationNote: "ok",
        exploitability: "medium",
      },
    ],
    "Risky",
    []
  );
  assert.equal(risky.score, 64); // 100 - 24 - 12
  assert.equal(risky.grade, "C");
  assert.deepEqual(risky.counts, { critical: 1, high: 1, medium: 0, low: 0 });
});

test("buildUnifiedDiff generates valid diff headers", () => {
  const diff = buildUnifiedDiff("app/main.py", "yaml.load(x)", "yaml.safe_load(x)");
  assert.ok(diff.includes("--- a/app/main.py"));
  assert.ok(diff.includes("+++ b/app/main.py"));
  assert.ok(diff.includes("- yaml.load(x)"));
  assert.ok(diff.includes("+ yaml.safe_load(x)"));
});

test("end-to-end deterministic fallback pipeline runs cleanly without GROQ_API_KEY", async () => {
  const originalKey = process.env.GROQ_API_KEY;
  delete process.env.GROQ_API_KEY;

  try {
    const demo = DEMO_SCENARIOS[2]; // Python RAG + prompt injection + .env.example false positive
    const collected = await collectAndScan({
      mode: "snippet",
      projectName: demo.repoName,
      files: demo.files,
    });

    const triage = await runTriageAgent({
      repoName: collected.repoName,
      files: collected.files,
      dependencies: collected.dependencies,
      staticFindings: collected.staticFindings,
    });
    assert.equal(triage.trace.status, "fallback");
    assert.ok(triage.stack.includes("Python"));

    const audit = await runAuditAgent({
      repoName: collected.repoName,
      files: collected.files,
      triage: {
        stack: triage.stack,
        entryPoints: triage.entryPoints,
        criticalFiles: triage.criticalFiles,
        attackSurfaceSummary: triage.attackSurfaceSummary,
      },
      staticFindings: collected.staticFindings,
      osvVulnerabilities: [],
    });
    assert.ok(audit.findings.length >= 2);

    const verify = await runVerifyAgent({
      repoName: collected.repoName,
      files: collected.files,
      findings: audit.findings,
    });
    assert.ok(verify.verifiedFindings.length >= 1);
    assert.ok(
      verify.rejectedFindings.some((r) => r.file === ".env.example"),
      "Expected .env.example placeholder secret to be rejected by Red Team Verifier"
    );

    const remediate = await runRemediateAgent({
      repoName: collected.repoName,
      files: collected.files,
      verifiedFindings: verify.verifiedFindings,
      rejectedFindings: verify.rejectedFindings,
      triage: {
        stack: triage.stack,
        entryPoints: triage.entryPoints,
        criticalFiles: triage.criticalFiles,
        attackSurfaceSummary: triage.attackSurfaceSummary,
      },
    });
    assert.ok(remediate.posture.score < 100);
    assert.ok(remediate.markdownReport.includes(demo.repoName));
  } finally {
    if (originalKey !== undefined) {
      process.env.GROQ_API_KEY = originalKey;
    }
  }
});
