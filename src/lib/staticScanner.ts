import type {
  CollectedFile,
  FileCategory,
  ParsedDependency,
  Severity,
  StaticFinding,
} from "@/types/audit";

export function inferFileCategory(path: string): FileCategory {
  const lower = path.toLowerCase();
  const base = lower.split("/").pop() ?? lower;

  if (
    base === "dockerfile" ||
    base.startsWith("dockerfile.") ||
    base.startsWith("docker-compose") ||
    lower.endsWith(".tf") ||
    lower.endsWith(".tfvars") ||
    lower.includes("k8s/") ||
    lower.includes("kubernetes/")
  ) {
    return "iac";
  }

  if (lower.includes(".github/workflows/") || base === ".gitlab-ci.yml") {
    return "ci";
  }

  if (
    base === "package.json" ||
    base === "requirements.txt" ||
    /^requirements-[a-z0-9_.-]+\.txt$/i.test(base) ||
    base === "go.mod" ||
    base === "cargo.toml"
  ) {
    return "dependency";
  }

  if (
    base.startsWith(".env") ||
    lower.includes("config") ||
    lower.endsWith(".json") ||
    lower.endsWith(".yml") ||
    lower.endsWith(".yaml") ||
    lower.endsWith(".toml")
  ) {
    return "config";
  }

  return "code";
}

function cleanSemver(rawVersion: string): string | null {
  const trimmed = rawVersion.trim();
  if (
    !trimmed ||
    trimmed === "*" ||
    trimmed === "latest" ||
    trimmed.startsWith("workspace:") ||
    trimmed.startsWith("file:") ||
    trimmed.startsWith("link:") ||
    trimmed.startsWith("git+") ||
    trimmed.startsWith("http://") ||
    trimmed.startsWith("https://")
  ) {
    return null;
  }

  // Handle OR ranges like "^1.2.3 || ^2.0.0" by taking first specifier
  const firstPart = trimmed.split("||")[0]?.trim() ?? "";
  const stripped = firstPart.replace(/^[\^~>=<=\sv]+/, "").trim();
  if (!stripped || !/^\d/.test(stripped)) {
    return null;
  }
  return stripped.split(/\s+/)[0] ?? null;
}

function parsePackageJsonDeps(file: CollectedFile): ParsedDependency[] {
  try {
    const parsed = JSON.parse(file.content) as {
      dependencies?: Record<string, unknown>;
      devDependencies?: Record<string, unknown>;
    };
    const combined = {
      ...(parsed.dependencies ?? {}),
      ...(parsed.devDependencies ?? {}),
    };

    const deps: ParsedDependency[] = [];
    for (const [name, rawVer] of Object.entries(combined)) {
      if (typeof rawVer !== "string") continue;
      const version = cleanSemver(rawVer);
      if (!version) continue;
      deps.push({
        name,
        version,
        ecosystem: "npm",
        sourceFile: file.path,
      });
    }
    return deps;
  } catch {
    return [];
  }
}

function parseRequirementsTxtDeps(file: CollectedFile): ParsedDependency[] {
  const deps: ParsedDependency[] = [];
  for (const rawLine of file.content.split(/\r?\n/)) {
    const line = rawLine.split("#")[0]?.trim() ?? "";
    if (!line || line.startsWith("-")) continue;

    // Supports: pkg==1.2.3, pkg[extra]==1.2.3, pkg>=1.2.3, pkg~=1.2.3
    const match = /^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:==|~=|>=|<=)\s*([A-Za-z0-9_.*+-]+)/.exec(
      line
    );
    if (!match) continue;
    const [, name, rawVersion] = match;
    const version = rawVersion.replace(/^\*/, "").trim();
    if (!name || !version) continue;
    deps.push({
      name,
      version,
      ecosystem: "PyPI",
      sourceFile: file.path,
    });
  }
  return deps;
}

function parseGoModDeps(file: CollectedFile): ParsedDependency[] {
  const deps: ParsedDependency[] = [];
  let inRequireBlock = false;

  for (const rawLine of file.content.split(/\r?\n/)) {
    const line = rawLine.split("//")[0]?.trim() ?? "";
    if (!line) continue;

    if (line.startsWith("require (")) {
      inRequireBlock = true;
      continue;
    }
    if (inRequireBlock && line === ")") {
      inRequireBlock = false;
      continue;
    }

    const candidate = line.startsWith("require ")
      ? line.slice("require ".length).trim()
      : inRequireBlock
        ? line
        : "";

    if (!candidate) continue;
    const match = /^([^\s]+)\s+v?(\d+\.\d+\.\d+(?:[+-][^\s]+)?)/.exec(candidate);
    if (!match) continue;

    deps.push({
      name: match[1],
      version: match[2],
      ecosystem: "Go",
      sourceFile: file.path,
    });
  }
  return deps;
}

function parseCargoTomlDeps(file: CollectedFile): ParsedDependency[] {
  const deps: ParsedDependency[] = [];
  let inDepsSection = false;

  for (const rawLine of file.content.split(/\r?\n/)) {
    const line = rawLine.split("#")[0]?.trim() ?? "";
    if (!line) continue;

    if (line.startsWith("[")) {
      inDepsSection = /^\[(?:dev-|build-)?dependencies\]$/i.test(line);
      continue;
    }

    if (!inDepsSection) continue;

    const simpleMatch = /^([A-Za-z0-9_-]+)\s*=\s*["']([^"']+)["']/.exec(line);
    if (simpleMatch) {
      const version = cleanSemver(simpleMatch[2]);
      if (version) {
        deps.push({
          name: simpleMatch[1],
          version,
          ecosystem: "crates.io",
          sourceFile: file.path,
        });
      }
      continue;
    }

    const tableMatch =
      /^([A-Za-z0-9_-]+)\s*=\s*\{[^}]*version\s*=\s*["']([^"']+)["']/.exec(line);
    if (tableMatch) {
      const version = cleanSemver(tableMatch[2]);
      if (version) {
        deps.push({
          name: tableMatch[1],
          version,
          ecosystem: "crates.io",
          sourceFile: file.path,
        });
      }
    }
  }
  return deps;
}

/**
 * Extracts dependencies across npm, PyPI, Go, and Cargo manifests.
 */
export function parseDependencies(files: CollectedFile[]): ParsedDependency[] {
  const all: ParsedDependency[] = [];
  const seen = new Set<string>();

  for (const file of files) {
    const base = (file.path.toLowerCase().split("/").pop() ?? "").trim();
    let extracted: ParsedDependency[] = [];

    if (base === "package.json") {
      extracted = parsePackageJsonDeps(file);
    } else if (
      base === "requirements.txt" ||
      /^requirements-[a-z0-9_.-]+\.txt$/i.test(base)
    ) {
      extracted = parseRequirementsTxtDeps(file);
    } else if (base === "go.mod") {
      extracted = parseGoModDeps(file);
    } else if (base === "cargo.toml") {
      extracted = parseCargoTomlDeps(file);
    }

    for (const dep of extracted) {
      const key = `${dep.ecosystem}:${dep.name.toLowerCase()}@${dep.version}:${dep.sourceFile}`;
      if (!seen.has(key)) {
        seen.add(key);
        all.push(dep);
      }
    }
  }

  return all;
}

/* -------------------------------------------------------------------------- */
/* Deterministic Static Pattern Rules                                         */
/* -------------------------------------------------------------------------- */

interface LineStaticRule {
  ruleId: string;
  title: string;
  severity: Severity;
  category: StaticFinding["category"];
  pattern: RegExp;
  fileFilter?: (lowerPath: string) => boolean;
}

const isCodeOrConfig = (p: string) =>
  !p.endsWith(".md") && !p.endsWith(".txt");
const isEnvFile = (p: string) => (p.split("/").pop() ?? "").startsWith(".env");
const isDockerfile = (p: string) =>
  p.endsWith("dockerfile") || p.includes("dockerfile.");
const isCompose = (p: string) => p.includes("docker-compose");
const isWorkflow = (p: string) => p.includes(".github/workflows/");
const isTerraform = (p: string) => p.endsWith(".tf") || p.endsWith(".tfvars");

const LINE_RULES: LineStaticRule[] = [
  {
    ruleId: "PG-SEC-001",
    title: "Potential Hardcoded Secret or Token Literal",
    severity: "critical",
    category: "secret",
    pattern:
      /(?:jwt[_-]?(?:fallback_)?secret|api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|db[_-]?password|password)\s*[:=]\s*["'][A-Za-z0-9_!@#$%^&*+=./-]{10,}["']/i,
    fileFilter: isCodeOrConfig,
  },
  {
    ruleId: "PG-SEC-002",
    title: "Known Provider Token or Private Key Material",
    severity: "critical",
    category: "secret",
    pattern:
      /(?:-----BEGIN (?:RSA|EC|OPENSSH|DSA|PRIVATE) KEY-----|sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})/,
  },
  {
    ruleId: "PG-SEC-003",
    title: "Plaintext Credential Assignment in Environment File",
    severity: "high",
    category: "secret",
    pattern:
      /^(?:[A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD)[A-Z0-9_]*)\s*=\s*["']?[A-Za-z0-9_!@#$%^&*+=-]{8,}["']?/i,
    fileFilter: isEnvFile,
  },
  {
    ruleId: "PG-APP-001",
    title: "Weak JWT Algorithm Validation ('none' Allowed)",
    severity: "critical",
    category: "code",
    pattern: /algorithms\s*:\s*\[[^\]]*["']none["'][^\]]*\]/i,
    fileFilter: isCodeOrConfig,
  },
  {
    ruleId: "PG-APP-002",
    title: "Potential Prototype Pollution via _.merge",
    severity: "high",
    category: "code",
    pattern: /_\.merge\s*\([^)]*(?:req\.|body|input|payload|params|query|metadata)/i,
    fileFilter: isCodeOrConfig,
  },
  {
    ruleId: "PG-APP-003",
    title: "Dynamic Code Evaluation (eval / new Function)",
    severity: "high",
    category: "code",
    pattern: /\b(?:eval|new\s+Function)\s*\(/,
    fileFilter: isCodeOrConfig,
  },
  {
    ruleId: "PG-APP-004",
    title: "Unsafe React HTML Injection (dangerouslySetInnerHTML)",
    severity: "high",
    category: "code",
    pattern: /dangerouslySetInnerHTML\s*=\s*\{\{/,
    fileFilter: isCodeOrConfig,
  },
  {
    ruleId: "PG-APP-005",
    title: "Unsafe YAML Deserialization (yaml.load with arbitrary Loader)",
    severity: "critical",
    category: "code",
    pattern: /yaml\.load\s*\([^)]*(?:Loader\s*=\s*yaml\.(?:Full|Unsafe)?Loader|[^,)]+\))/,
    fileFilter: (p) => p.endsWith(".py"),
  },
  {
    ruleId: "PG-APP-006",
    title: "Shell Command Execution Risk (exec / shell=True)",
    severity: "high",
    category: "code",
    pattern: /(?:subprocess\.(?:run|Popen|call)\([^)]*shell\s*=\s*True|child_process.*\bexec\s*\()/,
    fileFilter: isCodeOrConfig,
  },
  {
    ruleId: "PG-APP-007",
    title: "Potential Server-Side Request Forgery (Unvalidated Fetch Target)",
    severity: "high",
    category: "code",
    pattern:
      /(?:httpx|requests|urllib\.request|axios|fetch|client|session)\s*(?:\.(?:get|post|put|delete|request|urlopen))?\s*\(\s*(?:req\.|body\.|payload|url\b|target_?url|endpoint)/i,
    fileFilter: isCodeOrConfig,
  },
  {
    ruleId: "PG-APP-008",
    title: "Potential SQL Injection via String Interpolation",
    severity: "high",
    category: "code",
    pattern:
      /(?:\.query|\.execute)\s*\(\s*(?:`[^`]*\$\{|f["'][^"']*\{|["'][^"']*["']\s*\+)/i,
    fileFilter: isCodeOrConfig,
  },
  {
    ruleId: "PG-IAC-001",
    title: "Privileged Container Mode Enabled",
    severity: "critical",
    category: "iac",
    pattern: /^\s*privileged\s*:\s*true\b/i,
    fileFilter: (p) => isCompose(p) || p.endsWith(".yaml") || p.endsWith(".yml"),
  },
  {
    ruleId: "PG-IAC-002",
    title: "Host Docker Socket Mounted Inside Container",
    severity: "critical",
    category: "iac",
    pattern: /\/var\/run\/docker\.sock/,
    fileFilter: (p) => isCompose(p) || p.endsWith(".yaml") || p.endsWith(".yml"),
  },
  {
    ruleId: "PG-IAC-003",
    title: "Unverified Pipe-to-Shell Execution in Dockerfile",
    severity: "high",
    category: "iac",
    pattern: /(?:curl|wget)[^\n]*\|\s*(?:sh|bash)\b/i,
    fileFilter: isDockerfile,
  },
  {
    ruleId: "PG-IAC-004",
    title: "Non-Deterministic npm install in Container Build",
    severity: "low",
    category: "iac",
    pattern: /^\s*RUN\s+npm\s+install\b(?!.*--omit)/i,
    fileFilter: isDockerfile,
  },
  {
    ruleId: "PG-IAC-005",
    title: "Overly Permissive 0.0.0.0/0 Network CIDR in IaC",
    severity: "medium",
    category: "iac",
    pattern: /["']0\.0\.0\.0\/0["']/,
    fileFilter: isTerraform,
  },
  {
    ruleId: "PG-CI-001",
    title: "Dangerous GitHub Actions pull_request_target Trigger",
    severity: "critical",
    category: "ci",
    pattern: /^\s*pull_request_target\s*:/,
    fileFilter: isWorkflow,
  },
  {
    ruleId: "PG-CI-002",
    title: "GitHub Actions Expression Injection from Untrusted PR Context",
    severity: "critical",
    category: "ci",
    pattern:
      /\$\{\{\s*github\.event\.(?:pull_request|issue|comment)\.(?:title|body|head\.ref|head\.label)/,
    fileFilter: isWorkflow,
  },
  {
    ruleId: "PG-CI-003",
    title: "Unpinned GitHub Action Reference (@main / @master)",
    severity: "medium",
    category: "supply-chain",
    pattern: /uses\s*:\s*[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+@(?:main|master)\b/,
    fileFilter: isWorkflow,
  },
  {
    ruleId: "PG-CI-004",
    title: "Overly Broad GitHub Actions Token Permissions (write-all)",
    severity: "high",
    category: "ci",
    pattern: /permissions\s*:\s*write-all\b/i,
    fileFilter: isWorkflow,
  },
];

/**
 * Runs deterministic static security rules across collected files.
 */
export function scanStaticPatterns(files: CollectedFile[]): StaticFinding[] {
  const findings: StaticFinding[] = [];
  let seq = 1;

  for (const file of files) {
    const lowerPath = file.path.toLowerCase();
    const lines = file.content.split(/\r?\n/);

    for (let i = 0; i < lines.length; i++) {
      const lineText = lines[i];
      const lineNum = i + 1;

      for (const rule of LINE_RULES) {
        if (rule.fileFilter && !rule.fileFilter(lowerPath)) continue;
        if (rule.pattern.test(lineText)) {
          findings.push({
            id: `st-${seq++}`,
            ruleId: rule.ruleId,
            title: rule.title,
            severity: rule.severity,
            file: file.path,
            line: lineNum,
            evidence: lineText.trim().slice(0, 240),
            category: rule.category,
          });
        }
      }
    }

    // File-level check: Dockerfile missing explicit non-root USER
    if (isDockerfile(lowerPath) && !/^\s*USER\s+(?!root\b)\S+/im.test(file.content)) {
      const fromIndex = lines.findIndex((l) => /^\s*FROM\s+/i.test(l));
      findings.push({
        id: `st-${seq++}`,
        ruleId: "PG-IAC-006",
        title: "Container Runs as Root (No Non-Root USER Directive)",
        severity: "medium",
        file: file.path,
        line: fromIndex >= 0 ? fromIndex + 1 : 1,
        evidence: (lines[fromIndex >= 0 ? fromIndex : 0] ?? "FROM ...").trim(),
        category: "iac",
      });
    }
  }

  return findings;
}
