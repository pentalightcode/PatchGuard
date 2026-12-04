import test from "node:test";
import assert from "node:assert/strict";
import { DEMO_SCENARIOS } from "@/data/demos";
import { collectAndScan } from "@/lib/collector";
import {
  inferFileCategory,
  parseDependencies,
  scanStaticPatterns,
} from "@/lib/staticScanner";

test("inferFileCategory classifies manifests, IaC, CI, config, and code accurately", () => {
  assert.equal(inferFileCategory("package.json"), "dependency");
  assert.equal(inferFileCategory("requirements.txt"), "dependency");
  assert.equal(inferFileCategory("Dockerfile"), "iac");
  assert.equal(inferFileCategory("docker-compose.yml"), "iac");
  assert.equal(inferFileCategory(".github/workflows/ci.yml"), "ci");
  assert.equal(inferFileCategory(".env.example"), "config");
  assert.equal(inferFileCategory("src/app/api/checkout/route.ts"), "code");
});

test("parseDependencies extracts npm, PyPI, Go, and Cargo dependencies", () => {
  const deps = parseDependencies([
    {
      path: "package.json",
      category: "dependency",
      sizeBytes: 100,
      content: JSON.stringify({
        dependencies: { lodash: "^4.17.20", next: "14.1.0" },
        devDependencies: { typescript: "~5.3.0" },
      }),
    },
    {
      path: "requirements.txt",
      category: "dependency",
      sizeBytes: 50,
      content: "PyYAML==5.3.1\nurllib3==1.26.4\n# comment\n",
    },
    {
      path: "go.mod",
      category: "dependency",
      sizeBytes: 60,
      content: "module example.com/app\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.1\n)\n",
    },
    {
      path: "Cargo.toml",
      category: "dependency",
      sizeBytes: 60,
      content: '[package]\nname = "demo"\n[dependencies]\nserde = "1.0.195"\n',
    },
  ]);

  assert.equal(deps.length, 7);
  assert.ok(deps.some((d) => d.ecosystem === "npm" && d.name === "lodash" && d.version === "4.17.20"));
  assert.ok(deps.some((d) => d.ecosystem === "PyPI" && d.name === "PyYAML" && d.version === "5.3.1"));
  assert.ok(deps.some((d) => d.ecosystem === "Go" && d.name === "github.com/gin-gonic/gin" && d.version === "1.9.1"));
  assert.ok(deps.some((d) => d.ecosystem === "crates.io" && d.name === "serde" && d.version === "1.0.195"));
});

test("scanStaticPatterns catches critical patterns across all 3 demo scenarios", async () => {
  for (const demo of DEMO_SCENARIOS) {
    const res = await collectAndScan({
      mode: "snippet",
      projectName: demo.repoName,
      files: demo.files,
    });

    assert.equal(res.repoName, demo.repoName);
    assert.equal(res.files.length, demo.files.length);
    assert.ok(
      res.staticFindings.length >= 2,
      `Expected >=2 static findings in ${demo.id}, got ${res.staticFindings.length}`
    );
  }
});

test("scanStaticPatterns flags GitHub Actions pull_request_target injection and Dockerfile root", () => {
  const findings = scanStaticPatterns([
    {
      path: ".github/workflows/test.yml",
      category: "ci",
      sizeBytes: 200,
      content: [
        "on:",
        "  pull_request_target:",
        "    types: [opened]",
        "steps:",
        '  - run: echo "${{ github.event.pull_request.title }}"',
      ].join("\n"),
    },
    {
      path: "Dockerfile",
      category: "iac",
      sizeBytes: 40,
      content: "FROM node:20-alpine\nCMD [\"node\", \"index.js\"]",
    },
  ]);

  assert.ok(findings.some((f) => f.ruleId === "PG-CI-001"));
  assert.ok(findings.some((f) => f.ruleId === "PG-CI-002"));
  assert.ok(findings.some((f) => f.ruleId === "PG-IAC-006"));
});
