# PatchGuard — Autonomous Multi-Agent SecOps & Supply-Chain Auditor

**PatchGuard** is a Next.js App Router security engineering platform built for the **Zyrelyx Global AI Hackathon** (Dec 2026). It executes a 6-stage, serverless-safe security audit pipeline combining deterministic static analysis, real-time **OSV.dev** CVE lookups, and 4 specialized **Groq** AI agents with an anti-false-positive Red Team gate and minimal patch generation.

---

## 6-Stage SecOps Pipeline

1. **`POST /api/collect`** — *Collector & Deterministic Static Scan*
   - Supports public GitHub repositories (`https://github.com/<owner>/<repo>`) or custom snippet bundles.
   - Strict anti-SSRF URL validation, path traversal sanitization, file-size/token budgeting, dependency extraction (`npm`, `PyPI`, `Go`, `crates.io`), and 19+ deterministic static rules (`PG-SEC-*`, `PG-APP-*`, `PG-IAC-*`, `PG-CI-*`).
2. **`POST /api/osv`** — *OSV.dev Supply-Chain CVE Lookup*
   - Queries `https://api.osv.dev/v1/querybatch` and enriches matched advisories via `/v1/vulns/{id}` (zero hallucinated CVEs).
3. **`POST /api/agents/triage`** — *Agent 1: Surface Mapper*
   - Maps stack, entry points, and critical files while wrapping untrusted code in `<UNTRUSTED_CODE_FILE>` delimiters and checking for indirect prompt injection.
4. **`POST /api/agents/audit`** — *Agent 2: AppSec, IaC & Supply-Chain Auditor*
   - Cross-correlates raw files, triage map, static signals, and OSV.dev advisories into grounded findings.
5. **`POST /api/agents/verify`** — *Agent 3: Red Team Verifier*
   - Challenges candidate alerts against raw code evidence, rejects false positives (e.g., `.env.example` placeholders, prompt-injection decoy comments), and recalibrates severity/confidence.
6. **`POST /api/agents/remediate`** — *Agent 4: Patch Architect & Posture Scoring*
   - Computes deterministic security posture score (`0–100`, grade `A–F`), generates minimal `before`/`after`/`unifiedDiff` patches, and exports a Markdown audit report.

---

## Security & Reliability Controls

- **Server-Side Secrets Only:** `GROQ_API_KEY` and optional `GITHUB_TOKEN` are strictly read server-side from `.env.local` / environment variables.
- **Anti-SSRF:** `parseAndValidateGitHubUrl` and `safeGitHubFetch` enforce HTTPS-only `github.com` / `api.github.com` / `raw.githubusercontent.com` allowlists with manual redirect validation.
- **Anti-Prompt-Injection:** Untrusted repository contents are escaped inside `<UNTRUSTED_CODE_FILE>` tags, scanned deterministically, and optionally checked with `meta-llama/llama-prompt-guard-2-86m`.
- **Rate Limiting & Payload Caps:** Sliding-window per-IP rate limiting and strict Zod schema validation on every `/api/*` endpoint.
- **Resilient Model Cascade:** `openai/gpt-oss-120b` → `qwen/qwen3.8-27b` → `openai/gpt-oss-20b` with exponential backoff on HTTP `429`/`503` and deterministic fallback if offline.

---

## Third-Party Libraries & External APIs

- **Frameworks & Runtime:** Next.js 16 (App Router), React 19, TypeScript 5, Tailwind CSS 4
- **Validation & Icons:** Zod (`zod`), Lucide React (`lucide-react`)
- **External APIs:**
  - [Groq Cloud API](https://console.groq.com/) (`openai/gpt-oss-120b`, `qwen/qwen3.8-27b`, `openai/gpt-oss-20b`, `meta-llama/llama-prompt-guard-2-86m`)
  - [OSV.dev API](https://osv.dev/) (`/v1/querybatch`, `/v1/vulns/*`)
  - [GitHub REST API](https://docs.github.com/en/rest) (public repository metadata, git trees, raw file contents)

---

## Local Development & Verification

```bash
cp .env.example .env.local
# Add your GROQ_API_KEY to .env.local
npm install
npm run dev
```

Run checks:

```bash
npm test
npm run lint
npm run build
```
