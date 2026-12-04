import type {
  CollectRequest,
  CollectResponse,
  CollectedFile,
} from "@/types/audit";
import {
  SecurityValidationError,
  parseAndValidateGitHubUrl,
  safeGitHubFetch,
  sanitizeRelativePath,
} from "@/lib/security";
import {
  inferFileCategory,
  parseDependencies,
  scanStaticPatterns,
} from "@/lib/staticScanner";

const MAX_KEPT_FILES = 18;
const MAX_SNIPPET_FILES = 25;
const MAX_SINGLE_FILE_BYTES = 12_000;
const MAX_TOTAL_BYTES = 100_000;

const IGNORED_PATH_PREFIXES = [
  "node_modules/",
  ".git/",
  ".next/",
  "dist/",
  "build/",
  "out/",
  "coverage/",
  "vendor/",
  ".venv/",
  "venv/",
  "__pycache__/",
  "target/",
];

const IGNORED_EXACT_BASENAMES = new Set([
  "package-lock.json",
  "yarn.lock",
  "pnpm-lock.yaml",
  "poetry.lock",
  "cargo.lock",
  "go.sum",
]);

const ALLOWED_EXTENSIONS = new Set([
  ".ts",
  ".tsx",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
  ".py",
  ".go",
  ".rs",
  ".json",
  ".yml",
  ".yaml",
  ".toml",
  ".tf",
  ".tfvars",
  ".env",
  ".sh",
  ".sql",
  ".txt",
]);

function isCandidateRepoFile(path: string): boolean {
  const lower = path.toLowerCase();
  if (IGNORED_PATH_PREFIXES.some((prefix) => lower.startsWith(prefix) || lower.includes(`/${prefix}`))) {
    return false;
  }

  const base = lower.split("/").pop() ?? lower;
  if (IGNORED_EXACT_BASENAMES.has(base)) {
    return false;
  }

  if (
    base === "dockerfile" ||
    base.startsWith("dockerfile.") ||
    base === "go.mod" ||
    base === "cargo.toml" ||
    base === "requirements.txt" ||
    base.startsWith(".env")
  ) {
    return true;
  }

  const dotIdx = base.lastIndexOf(".");
  if (dotIdx === -1) return false;
  const ext = base.slice(dotIdx);
  return ALLOWED_EXTENSIONS.has(ext);
}

function scoreFilePriority(path: string): number {
  const lower = path.toLowerCase();
  const base = lower.split("/").pop() ?? lower;

  if (
    base === "package.json" ||
    base === "requirements.txt" ||
    base === "go.mod" ||
    base === "cargo.toml"
  ) {
    return 100;
  }
  if (
    base === "dockerfile" ||
    base.startsWith("dockerfile.") ||
    base.startsWith("docker-compose") ||
    lower.includes(".github/workflows/") ||
    lower.endsWith(".tf")
  ) {
    return 90;
  }
  if (
    base.startsWith(".env") ||
    /(?:auth|login|jwt|token|session|secret|security|middleware|webhook|checkout|payment|admin)/.test(
      lower
    )
  ) {
    return 80;
  }
  if (
    lower.includes("/api/") ||
    lower.startsWith("api/") ||
    lower.includes("route.") ||
    lower.includes("routes/") ||
    base === "app.py" ||
    base === "main.py" ||
    base === "server.ts" ||
    base === "server.js"
  ) {
    return 70;
  }
  if (lower.endsWith(".ts") || lower.endsWith(".tsx") || lower.endsWith(".py") || lower.endsWith(".go")) {
    return 50;
  }
  return 30;
}

function truncateContent(content: string, maxBytes: number): { text: string; truncated: boolean; sizeBytes: number } {
  const rawBytes = Buffer.byteLength(content, "utf8");
  if (rawBytes <= maxBytes) {
    return { text: content, truncated: false, sizeBytes: rawBytes };
  }

  // Trim safely by character slice until byte length fits budget
  let sliceLen = Math.min(content.length, maxBytes);
  let sliced = content.slice(0, sliceLen);
  while (Buffer.byteLength(sliced, "utf8") > maxBytes && sliceLen > 0) {
    sliceLen = Math.floor(sliceLen * 0.9);
    sliced = content.slice(0, sliceLen);
  }

  const annotated = `${sliced}\n/* [PatchGuard: truncated to ${maxBytes} bytes] */`;
  return {
    text: annotated,
    truncated: true,
    sizeBytes: Buffer.byteLength(annotated, "utf8"),
  };
}

function buildGitHubHeaders(): Record<string, string> {
  const headers: Record<string, string> = {
    Accept: "application/vnd.github+json",
    "User-Agent": "PatchGuard-SecOps-Auditor/1.0",
  };
  const token = process.env.GITHUB_TOKEN?.trim();
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  return headers;
}

async function mapWithConcurrency<T, R>(
  items: T[],
  limit: number,
  worker: (item: T) => Promise<R>
): Promise<R[]> {
  const results: R[] = new Array(items.length);
  let nextIndex = 0;

  async function runWorker() {
    while (nextIndex < items.length) {
      const idx = nextIndex++;
      results[idx] = await worker(items[idx]);
    }
  }

  const workers = Array.from({ length: Math.min(limit, items.length) }, () => runWorker());
  await Promise.all(workers);
  return results;
}

export async function collectAndScan(request: CollectRequest): Promise<CollectResponse> {
  const startedAt = Date.now();

  if (request.mode === "snippet") {
    if (!request.files || request.files.length === 0) {
      throw new SecurityValidationError("Snippet mode requires at least one file.");
    }
    if (request.files.length > MAX_SNIPPET_FILES) {
      throw new SecurityValidationError(`Snippet mode allows at most ${MAX_SNIPPET_FILES} files.`);
    }

    const collected: CollectedFile[] = [];
    let totalBytes = 0;

    for (const rawFile of request.files) {
      const cleanPath = sanitizeRelativePath(rawFile.path);
      const remainingBudget = MAX_TOTAL_BYTES - totalBytes;
      if (remainingBudget <= 256) break;

      const cap = Math.min(MAX_SINGLE_FILE_BYTES, remainingBudget);
      const { text, truncated, sizeBytes } = truncateContent(rawFile.content, cap);
      totalBytes += sizeBytes;

      collected.push({
        path: cleanPath,
        content: text,
        category: inferFileCategory(cleanPath),
        truncated,
        sizeBytes,
      });
    }

    const dependencies = parseDependencies(collected);
    const staticFindings = scanStaticPatterns(collected);
    const durationMs = Date.now() - startedAt;

    return {
      repoName: request.projectName?.trim() || "snippet/custom-audit",
      files: collected,
      dependencies,
      staticFindings,
      stats: {
        totalFilesScanned: request.files.length,
        keptFiles: collected.length,
        totalBytesSent: totalBytes,
      },
      trace: {
        step: "collector",
        label: "Collector & Static Scan",
        status: "ok",
        durationMs,
        summary: `Collected ${collected.length} files, parsed ${dependencies.length} dependencies, flagged ${staticFindings.length} static patterns.`,
        timestamp: new Date().toISOString(),
      },
    };
  }

  // GitHub mode
  const { owner, repo, normalizedUrl } = parseAndValidateGitHubUrl(request.repoUrl);
  const headers = buildGitHubHeaders();

  const repoMetaRes = await safeGitHubFetch(
    `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`,
    { headers, timeoutMs: 8000 }
  );

  if (repoMetaRes.status === 404) {
    throw new SecurityValidationError(
      `Public GitHub repository not found: ${owner}/${repo}`,
      404
    );
  }
  if (repoMetaRes.status === 403 || repoMetaRes.status === 429) {
    throw new SecurityValidationError(
      "GitHub REST API rate limit reached. Try again later or configure GITHUB_TOKEN.",
      429
    );
  }
  if (!repoMetaRes.ok) {
    throw new SecurityValidationError(
      `GitHub API returned HTTP ${repoMetaRes.status} for ${owner}/${repo}.`,
      502
    );
  }

  const repoMeta = (await repoMetaRes.json()) as {
    default_branch?: string;
    full_name?: string;
  };
  const branch = repoMeta.default_branch || "main";
  const repoName = repoMeta.full_name || `${owner}/${repo}`;

  const treeRes = await safeGitHubFetch(
    `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/git/trees/${encodeURIComponent(branch)}?recursive=1`,
    { headers, timeoutMs: 9000 }
  );

  if (!treeRes.ok) {
    throw new SecurityValidationError(
      `Failed to read repository tree for ${repoName}@${branch} (HTTP ${treeRes.status}).`,
      502
    );
  }

  const treeJson = (await treeRes.json()) as {
    tree?: Array<{ path?: string; type?: string; size?: number }>;
  };

  const blobs = (treeJson.tree ?? []).filter(
    (entry): entry is { path: string; type: "blob"; size?: number } =>
      entry.type === "blob" &&
      typeof entry.path === "string" &&
      (entry.size ?? 0) <= 250_000 &&
      isCandidateRepoFile(entry.path)
  );

  const prioritized = [...blobs]
    .sort((a, b) => scoreFilePriority(b.path) - scoreFilePriority(a.path))
    .slice(0, MAX_KEPT_FILES);

  const rawContents = await mapWithConcurrency(prioritized, 6, async (entry) => {
    const encodedPath = entry.path
      .split("/")
      .map((seg) => encodeURIComponent(seg))
      .join("/");
    const rawUrl = `https://raw.githubusercontent.com/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/${encodeURIComponent(branch)}/${encodedPath}`;
    try {
      const res = await safeGitHubFetch(rawUrl, {
        headers: { "User-Agent": "PatchGuard-SecOps-Auditor/1.0" },
        timeoutMs: 6000,
      });
      if (!res.ok) return null;
      const content = await res.text();
      return { path: entry.path, content };
    } catch {
      return null;
    }
  });

  const collected: CollectedFile[] = [];
  let totalBytes = 0;

  for (const item of rawContents) {
    if (!item) continue;
    const remainingBudget = MAX_TOTAL_BYTES - totalBytes;
    if (remainingBudget <= 256) break;

    const cleanPath = sanitizeRelativePath(item.path);
    const cap = Math.min(MAX_SINGLE_FILE_BYTES, remainingBudget);
    const { text, truncated, sizeBytes } = truncateContent(item.content, cap);
    totalBytes += sizeBytes;

    collected.push({
      path: cleanPath,
      content: text,
      category: inferFileCategory(cleanPath),
      truncated,
      sizeBytes,
    });
  }

  const dependencies = parseDependencies(collected);
  const staticFindings = scanStaticPatterns(collected);
  const durationMs = Date.now() - startedAt;

  return {
    repoName,
    sourceUrl: normalizedUrl,
    branch,
    files: collected,
    dependencies,
    staticFindings,
    stats: {
      totalFilesScanned: treeJson.tree?.length ?? blobs.length,
      keptFiles: collected.length,
      totalBytesSent: totalBytes,
    },
    trace: {
      step: "collector",
      label: "Collector & Static Scan",
      status: "ok",
      durationMs,
      summary: `Fetched ${collected.length}/${treeJson.tree?.length ?? blobs.length} files from ${repoName}@${branch}, parsed ${dependencies.length} deps, flagged ${staticFindings.length} static findings.`,
      timestamp: new Date().toISOString(),
    },
  };
}
