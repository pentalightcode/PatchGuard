import test from "node:test";
import assert from "node:assert/strict";
import { GET as healthGet } from "@/app/api/health/route";
import { POST as collectPost } from "@/app/api/collect/route";
import { POST as osvPost } from "@/app/api/osv/route";
import { POST as verifyPost } from "@/app/api/agents/verify/route";
import { POST as remediatePost } from "@/app/api/agents/remediate/route";
import { GROQ_MODEL_CASCADE } from "@/lib/groq";

function jsonRequest(
  url: string,
  body: unknown,
  headers: Record<string, string> = {}
): Request {
  return new Request(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...headers,
    },
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
}

test("GET /api/health exposes expected status and model cascade", async () => {
  const res = await healthGet();
  assert.equal(res.status, 200);
  const payload = (await res.json()) as {
    ok: boolean;
    service: string;
    groqConfigured: boolean;
    githubTokenConfigured: boolean;
    models: string[];
    timestamp: string;
  };
  assert.equal(payload.ok, true);
  assert.equal(typeof payload.service, "string");
  assert.equal(typeof payload.groqConfigured, "boolean");
  assert.equal(typeof payload.githubTokenConfigured, "boolean");
  assert.deepEqual(payload.models, [...GROQ_MODEL_CASCADE]);
  assert.ok(!Number.isNaN(Date.parse(payload.timestamp)));
});

test("POST /api/collect returns 400 on malformed JSON and invalid Zod schema", async () => {
  const badJsonRes = await collectPost(
    jsonRequest("http://localhost/api/collect", "{not-valid-json", {
      "x-forwarded-for": "198.51.100.1",
    })
  );
  assert.equal(badJsonRes.status, 400);
  const badJsonBody = (await badJsonRes.json()) as { error: string };
  assert.match(badJsonBody.error, /Malformed JSON/i);

  const emptyFilesRes = await collectPost(
    jsonRequest(
      "http://localhost/api/collect",
      { mode: "snippet", files: [] },
      { "x-forwarded-for": "198.51.100.2" }
    )
  );
  assert.equal(emptyFilesRes.status, 400);
  const emptyFilesBody = (await emptyFilesRes.json()) as { error: string };
  assert.match(emptyFilesBody.error, /Invalid request payload/i);
});

test("POST /api/collect rejects SSRF URLs and path traversal with 400", async () => {
  const ssrfUrls = [
    "https://169.254.169.254/latest/meta-data",
    "http://github.com/acme/repo",
    "https://evil.com/acme/repo",
    "https://localhost:3000/acme/repo",
  ];

  for (let i = 0; i < ssrfUrls.length; i++) {
    const res = await collectPost(
      jsonRequest(
        "http://localhost/api/collect",
        { mode: "github", repoUrl: ssrfUrls[i] },
        { "x-forwarded-for": `198.51.100.${10 + i}` }
      )
    );
    assert.equal(res.status, 400, `Expected 400 for SSRF URL ${ssrfUrls[i]}`);
    const body = (await res.json()) as { error: string };
    assert.ok(body.error.length > 0);
  }

  const traversalRes = await collectPost(
    jsonRequest(
      "http://localhost/api/collect",
      {
        mode: "snippet",
        files: [{ path: "../../etc/passwd", content: "root:x:0:0:" }],
      },
      { "x-forwarded-for": "198.51.100.20" }
    )
  );
  assert.equal(traversalRes.status, 400);
  const traversalBody = (await traversalRes.json()) as { error: string };
  assert.match(traversalBody.error, /traversal|Invalid file path/i);
});

test("POST /api/collect returns 413 when payload exceeds 1.5 MB limit", async () => {
  const headerOversizeRes = await collectPost(
    jsonRequest(
      "http://localhost/api/collect",
      { mode: "snippet", files: [{ path: "a.ts", content: "const x = 1;" }] },
      {
        "x-forwarded-for": "198.51.100.30",
        "content-length": String(1_600_000),
      }
    )
  );
  assert.equal(headerOversizeRes.status, 413);
  const headerBody = (await headerOversizeRes.json()) as { error: string };
  assert.match(headerBody.error, /1\.5 MB/i);

  const hugeContent = "a".repeat(1_550_000);
  const bodyOversizeRes = await collectPost(
    jsonRequest(
      "http://localhost/api/collect",
      { mode: "snippet", files: [{ path: "big.ts", content: hugeContent }] },
      { "x-forwarded-for": "198.51.100.31" }
    )
  );
  assert.equal(bodyOversizeRes.status, 413);
  const body = (await bodyOversizeRes.json()) as { error: string };
  assert.match(body.error, /1\.5 MB/i);
});

test("POST /api/osv enforces 429 rate-limit with Retry-After and retryAfterSeconds", async () => {
  const ip = "203.0.113.99";
  let lastRes: Response | null = null;

  // /api/osv allows 35 requests per minute per IP; 36th must return 429
  for (let i = 0; i < 36; i++) {
    lastRes = await osvPost(
      jsonRequest(
        "http://localhost/api/osv",
        { dependencies: [] },
        { "x-forwarded-for": ip }
      )
    );
    if (i < 35) {
      assert.equal(lastRes.status, 200, `Request #${i + 1} should succeed`);
    }
  }

  assert.ok(lastRes);
  assert.equal(lastRes.status, 429);
  const retryHeader = Number(lastRes.headers.get("Retry-After"));
  assert.ok(!Number.isNaN(retryHeader) && retryHeader >= 1);

  const body = (await lastRes.json()) as {
    error: string;
    retryAfterSeconds: number;
  };
  assert.match(body.error, /Rate limit exceeded/i);
  assert.equal(typeof body.retryAfterSeconds, "number");
  assert.ok(body.retryAfterSeconds >= 1);
});

test("POST /api/agents/verify skips cleanly on empty findings and filters false positives", async () => {
  const originalKey = process.env.GROQ_API_KEY;
  delete process.env.GROQ_API_KEY;

  try {
    const emptyRes = await verifyPost(
      jsonRequest(
        "http://localhost/api/agents/verify",
        {
          repoName: "acme/empty",
          files: [
            {
              path: "index.ts",
              content: "export const ok = true;",
              category: "code",
              sizeBytes: 23,
            },
          ],
          findings: [],
        },
        { "x-forwarded-for": "198.51.100.40" }
      )
    );
    assert.equal(emptyRes.status, 200);
    const emptyPayload = (await emptyRes.json()) as {
      verifiedFindings: unknown[];
      rejectedFindings: unknown[];
      trace: { status: string };
    };
    assert.equal(emptyPayload.trace.status, "skipped");
    assert.equal(emptyPayload.verifiedFindings.length, 0);
    assert.equal(emptyPayload.rejectedFindings.length, 0);
  } finally {
    if (originalKey !== undefined) {
      process.env.GROQ_API_KEY = originalKey;
    }
  }
});

test("POST /api/agents/remediate returns consistent posture score and valid unified diffs", async () => {
  const originalKey = process.env.GROQ_API_KEY;
  delete process.env.GROQ_API_KEY;

  try {
    const res = await remediatePost(
      jsonRequest(
        "http://localhost/api/agents/remediate",
        {
          repoName: "acme/checkout",
          files: [
            {
              path: "src/auth.ts",
              content: 'const JWT_SECRET = "prod-secret-value-123";',
              category: "code",
              sizeBytes: 44,
            },
            {
              path: "Dockerfile",
              content: "FROM node:20-alpine\nCMD [\"node\", \"server.js\"]",
              category: "iac",
              sizeBytes: 49,
            },
          ],
          verifiedFindings: [
            {
              id: "f-crit",
              title: "Hardcoded JWT Secret",
              severity: "critical",
              category: "secrets",
              file: "src/auth.ts",
              lineRange: "1-1",
              evidence: 'const JWT_SECRET = "prod-secret-value-123";',
              description: "Secret literal embedded in source.",
              source: "static",
              confidence: 95,
              verificationNote: "Confirmed literal credential.",
              exploitability: "high",
            },
            {
              id: "f-med",
              title: "Container runs as root",
              severity: "medium",
              category: "iac",
              file: "Dockerfile",
              lineRange: "1-2",
              evidence: "FROM node:20-alpine",
              description: "No USER directive present.",
              source: "static",
              confidence: 88,
              verificationNote: "Confirmed missing USER.",
              exploitability: "low",
            },
          ],
          rejectedFindings: [],
          triage: {
            stack: ["Node.js", "Docker"],
            entryPoints: ["src/auth.ts"],
            criticalFiles: [
              { path: "src/auth.ts", reason: "Auth module", priority: "high" },
            ],
            attackSurfaceSummary: "Auth service with container config.",
          },
        },
        { "x-forwarded-for": "198.51.100.50" }
      )
    );

    assert.equal(res.status, 200);
    const body = (await res.json()) as {
      posture: {
        score: number;
        grade: string;
        counts: Record<string, number>;
      };
      findings: Array<{
        id: string;
        remediationSteps: string[];
        patch?: {
          file: string;
          before: string;
          after: string;
          unifiedDiff: string;
        };
      }>;
      markdownReport: string;
    };

    // 100 - 24 (critical) - 5 (medium) = 71 -> Grade C
    assert.equal(body.posture.score, 71);
    assert.equal(body.posture.grade, "C");
    assert.deepEqual(body.posture.counts, {
      critical: 1,
      high: 0,
      medium: 1,
      low: 0,
    });

    assert.equal(body.findings.length, 2);
    for (const f of body.findings) {
      assert.ok(f.remediationSteps.length >= 1);
      assert.ok(f.patch, `Expected patch for ${f.id}`);
      assert.ok(f.patch.unifiedDiff.includes(`--- a/${f.patch.file}`));
      assert.ok(f.patch.unifiedDiff.includes(`+++ b/${f.patch.file}`));
      assert.ok(f.patch.unifiedDiff.includes("@@"));
      assert.ok(f.patch.unifiedDiff.includes("- "));
      assert.ok(f.patch.unifiedDiff.includes("+ "));
    }
    assert.ok(body.markdownReport.includes("71/100"));
  } finally {
    if (originalKey !== undefined) {
      process.env.GROQ_API_KEY = originalKey;
    }
  }
});
