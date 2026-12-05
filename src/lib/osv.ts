import dns from "node:dns";
import net from "node:net";
import type {
  OsvRequest,
  OsvResponse,
  OsvVulnerability,
  ParsedDependency,
  Severity,
} from "@/types/audit";

try {
  dns.setDefaultResultOrder("ipv4first");
  if (typeof net.setDefaultAutoSelectFamilyAttemptTimeout === "function") {
    net.setDefaultAutoSelectFamilyAttemptTimeout(2000);
  }
} catch {
  // Ignore in edge runtimes where node:dns/net setters are unavailable
}

const OSV_API_BASE = "https://api.osv.dev/v1";

interface OsvBatchQueryResponse {
  results?: Array<{
    vulns?: Array<{ id: string; modified?: string }>;
  }>;
}

interface OsvVulnDetail {
  id: string;
  summary?: string;
  details?: string;
  aliases?: string[];
  severity?: Array<{ type?: string; score?: string }>;
  database_specific?: { severity?: string };
  affected?: Array<{
    package?: { name?: string; ecosystem?: string };
    ranges?: Array<{
      type?: string;
      events?: Array<{ introduced?: string; fixed?: string }>;
    }>;
  }>;
  references?: Array<{ type?: string; url?: string }>;
}

const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
};

function mapDatabaseSeverity(raw?: string): Severity | null {
  if (!raw) return null;
  const upper = raw.toUpperCase();
  if (upper === "CRITICAL") return "critical";
  if (upper === "HIGH") return "high";
  if (upper === "MODERATE" || upper === "MEDIUM") return "medium";
  if (upper === "LOW") return "low";
  return null;
}

function inferSeverityFromCvssVector(vector?: string): Severity | null {
  if (!vector) return null;
  // Numeric score if directly provided
  const num = Number(vector);
  if (!Number.isNaN(num) && num > 0) {
    if (num >= 9.0) return "critical";
    if (num >= 7.0) return "high";
    if (num >= 4.0) return "medium";
    return "low";
  }

  // CVSS v3 vector heuristic when numeric score is omitted
  if (vector.startsWith("CVSS:3")) {
    const hasHighCIA =
      vector.includes("C:H") && vector.includes("I:H") && vector.includes("A:H");
    const networkNoPriv = vector.includes("AV:N") && vector.includes("PR:N");
    if (hasHighCIA && networkNoPriv) return "critical";
    if (vector.includes("C:H") || vector.includes("I:H") || vector.includes("A:H")) {
      return "high";
    }
    if (vector.includes("C:L") || vector.includes("I:L")) return "medium";
    return "low";
  }

  return null;
}

function resolveVulnerabilitySeverity(detail: OsvVulnDetail): Severity {
  const dbSev = mapDatabaseSeverity(detail.database_specific?.severity);
  if (dbSev) return dbSev;

  for (const entry of detail.severity ?? []) {
    const inferred = inferSeverityFromCvssVector(entry.score);
    if (inferred) return inferred;
  }

  return "medium";
}

function extractFixedVersion(
  detail: OsvVulnDetail,
  packageName: string
): string | undefined {
  const lowerPkg = packageName.toLowerCase();
  for (const affected of detail.affected ?? []) {
    if (
      affected.package?.name &&
      affected.package.name.toLowerCase() !== lowerPkg
    ) {
      continue;
    }
    for (const range of affected.ranges ?? []) {
      for (const event of range.events ?? []) {
        if (event.fixed) return event.fixed;
      }
    }
  }
  return undefined;
}

async function fetchVulnDetail(vulnId: string): Promise<OsvVulnDetail | null> {
  try {
    const res = await fetch(
      `${OSV_API_BASE}/vulns/${encodeURIComponent(vulnId)}`,
      {
        headers: { Accept: "application/json" },
        signal: AbortSignal.timeout(3500),
      }
    );
    if (!res.ok) return null;
    return (await res.json()) as OsvVulnDetail;
  } catch {
    return null;
  }
}

function dedupeDependencies(deps: ParsedDependency[]): ParsedDependency[] {
  const seen = new Set<string>();
  const unique: ParsedDependency[] = [];
  for (const dep of deps) {
    const key = `${dep.ecosystem}:${dep.name.toLowerCase()}@${dep.version}`;
    if (!seen.has(key)) {
      seen.add(key);
      unique.push(dep);
    }
  }
  return unique.slice(0, 100);
}

/**
 * Queries OSV.dev /v1/querybatch and enriches matched vulnerability IDs with real advisory metadata.
 */
export async function queryOsvVulnerabilities(
  request: OsvRequest
): Promise<OsvResponse> {
  const startedAt = Date.now();
  const uniqueDeps = dedupeDependencies(request.dependencies);

  if (uniqueDeps.length === 0) {
    return {
      vulnerabilities: [],
      scannedPackages: 0,
      trace: {
        step: "osv",
        label: "OSV.dev CVE Lookup",
        status: "skipped",
        durationMs: Date.now() - startedAt,
        summary: "No pinned dependencies detected in manifests; skipped OSV.dev lookup.",
        timestamp: new Date().toISOString(),
      },
    };
  }

  try {
    const batchPayload = {
      queries: uniqueDeps.map((dep) => ({
        version: dep.version,
        package: {
          name: dep.name,
          ecosystem: dep.ecosystem,
        },
      })),
    };

    const batchRes = await fetch(`${OSV_API_BASE}/querybatch`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify(batchPayload),
      signal: AbortSignal.timeout(7000),
    });

    if (!batchRes.ok) {
      throw new Error(`OSV querybatch HTTP ${batchRes.status}`);
    }

    const batchData = (await batchRes.json()) as OsvBatchQueryResponse;
    const results = batchData.results ?? [];

    const matches: Array<{ dep: ParsedDependency; vulnId: string }> = [];
    const perPackageIds: Array<{ dep: ParsedDependency; ids: string[] }> = [];

    results.forEach((entry, idx) => {
      const dep = uniqueDeps[idx];
      if (!dep || !entry.vulns?.length) return;
      const ids: string[] = [];
      for (const v of entry.vulns) {
        if (!v.id) continue;
        matches.push({ dep, vulnId: v.id });
        ids.push(v.id);
      }
      if (ids.length > 0) {
        perPackageIds.push({ dep, ids });
      }
    });

    // Round-robin selection across affected packages so one noisy package
    // does not starve detail enrichment for other dependencies.
    const uniqueVulnIds = new Set<string>();
    const maxDetailIds = 16;
    let round = 0;
    while (uniqueVulnIds.size < maxDetailIds) {
      let addedInRound = false;
      for (const bucket of perPackageIds) {
        if (round < bucket.ids.length) {
          uniqueVulnIds.add(bucket.ids[round]);
          addedInRound = true;
          if (uniqueVulnIds.size >= maxDetailIds) break;
        }
      }
      if (!addedInRound) break;
      round += 1;
    }

    const detailMap = new Map<string, OsvVulnDetail>();
    const idsToFetch = Array.from(uniqueVulnIds);

    // Fetch advisory details in parallel batches of 12 to keep OSV stage under ~4s
    for (let i = 0; i < idsToFetch.length; i += 12) {
      const slice = idsToFetch.slice(i, i + 12);
      const details = await Promise.all(slice.map((id) => fetchVulnDetail(id)));
      details.forEach((detail, offset) => {
        if (detail) {
          detailMap.set(slice[offset], detail);
        }
      });
    }

    const vulns: OsvVulnerability[] = [];
    const seenResultKey = new Set<string>();

    for (const { dep, vulnId } of matches) {
      const resultKey = `${vulnId}:${dep.name.toLowerCase()}@${dep.version}`;
      if (seenResultKey.has(resultKey)) continue;
      seenResultKey.add(resultKey);

      const detail = detailMap.get(vulnId);
      const summary =
        detail?.summary?.trim() ||
        detail?.details?.trim().slice(0, 180) ||
        `Known vulnerability ${vulnId} affecting ${dep.name}@${dep.version}`;

      vulns.push({
        id: vulnId,
        packageName: dep.name,
        version: dep.version,
        ecosystem: dep.ecosystem,
        summary,
        severity: detail ? resolveVulnerabilitySeverity(detail) : "medium",
        fixedVersion: detail ? extractFixedVersion(detail, dep.name) : undefined,
        aliases: detail?.aliases ?? [],
        referenceUrl: `https://osv.dev/vulnerability/${encodeURIComponent(vulnId)}`,
      });
    }

    vulns.sort(
      (a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]
    );

    const durationMs = Date.now() - startedAt;
    return {
      vulnerabilities: vulns,
      scannedPackages: uniqueDeps.length,
      trace: {
        step: "osv",
        label: "OSV.dev CVE Lookup",
        status: "ok",
        durationMs,
        summary: `Queried ${uniqueDeps.length} dependencies on OSV.dev; matched ${vulns.length} real advisories.`,
        timestamp: new Date().toISOString(),
      },
    };
  } catch (err) {
    const durationMs = Date.now() - startedAt;
    const message = err instanceof Error ? err.message : "OSV.dev unreachable";
    return {
      vulnerabilities: [],
      scannedPackages: uniqueDeps.length,
      trace: {
        step: "osv",
        label: "OSV.dev CVE Lookup",
        status: "fallback",
        durationMs,
        summary: `OSV.dev lookup degraded (${message}); continuing with static & AI analysis.`,
        timestamp: new Date().toISOString(),
      },
    };
  }
}
