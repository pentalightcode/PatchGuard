import type {
  AgentId,
  AgentTraceStep,
  AuditRequest,
  AuditResponse,
  CollectRequest,
  CollectResponse,
  FullAuditSnapshot,
  OsvRequest,
  OsvResponse,
  RemediateRequest,
  RemediateResponse,
  StaticFinding,
  TriageRequest,
  TriageResult,
  VerifyRequest,
  VerifyResponse,
} from "@/types/audit";
import { buildFallbackStepResponses } from "@/components/lib/fallbackEngine";

export interface PipelineStageMeta {
  id: AgentId;
  order: number;
  endpoint: string;
  label: string;
  role: string;
}

export const PIPELINE_STAGES: PipelineStageMeta[] = [
  {
    id: "collector",
    order: 1,
    endpoint: "/api/collect",
    label: "Collector & Static Scan",
    role: "Repo Fetch + Anti-SSRF + Regex Scanner",
  },
  {
    id: "osv",
    order: 2,
    endpoint: "/api/osv",
    label: "OSV.dev CVE Lookup",
    role: "Real-Time Supply-Chain Advisory Batch",
  },
  {
    id: "triage",
    order: 3,
    endpoint: "/api/agents/triage",
    label: "Agent 1 — Surface Mapper",
    role: "Stack & Attack Surface Prioritization",
  },
  {
    id: "audit",
    order: 4,
    endpoint: "/api/agents/audit",
    label: "Agent 2 — AppSec & IaC Auditor",
    role: "Cross-Signal Vulnerability Correlation",
  },
  {
    id: "verify",
    order: 5,
    endpoint: "/api/agents/verify",
    label: "Agent 3 — Red Team Verifier",
    role: "Evidence Challenge & False-Positive Gate",
  },
  {
    id: "remediate",
    order: 6,
    endpoint: "/api/agents/remediate",
    label: "Agent 4 — Patch Architect",
    role: "Minimal Diffs, Posture Score & Report",
  },
];

export type ExecutionMode = "live" | "fallback";
export type FallbackReason = "manual" | "unavailable" | null;
export type ApiErrorKind = "validation" | "payload-too-large" | "rate-limit" | "server";

export class PipelineApiError extends Error {
  status: number;
  kind: ApiErrorKind;
  stage: AgentId;
  endpoint: string;
  retryAfterSeconds?: number;

  constructor(params: {
    message: string;
    status: number;
    kind: ApiErrorKind;
    stage: AgentId;
    endpoint: string;
    retryAfterSeconds?: number;
  }) {
    super(params.message);
    this.name = "PipelineApiError";
    this.status = params.status;
    this.kind = params.kind;
    this.stage = params.stage;
    this.endpoint = params.endpoint;
    this.retryAfterSeconds = params.retryAfterSeconds;
  }
}

export interface OrchestratorCallbacks {
  onStageStart: (stage: AgentId) => void;
  onTrace: (trace: AgentTraceStep, mode: ExecutionMode) => void;
  onFallbackTriggered?: (reason: Exclude<FallbackReason, null>, detail: string) => void;
  onCollectComplete?: (collect: CollectResponse) => void;
  onPartialTriage?: (triage: Omit<TriageResult, "trace">) => void;
}

export interface OrchestrationOutcome {
  snapshot: FullAuditSnapshot;
  staticFindings: StaticFinding[];
  mode: ExecutionMode;
  fallbackReason: FallbackReason;
  fallbackDetail?: string;
}

class RouteUnavailableError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "RouteUnavailableError";
  }
}

function sleepAbortable(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new DOMException("Aborted", "AbortError"));
      return;
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(new DOMException("Aborted", "AbortError"));
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

function parseRetryAfter(headerValue: string | null, bodyValue?: unknown): number | undefined {
  if (typeof bodyValue === "number" && Number.isFinite(bodyValue) && bodyValue > 0) {
    return Math.ceil(bodyValue);
  }
  if (headerValue) {
    const parsed = Number(headerValue.trim());
    if (Number.isFinite(parsed) && parsed > 0) {
      return Math.ceil(parsed);
    }
  }
  return undefined;
}

function classifyHttpError(status: number): ApiErrorKind {
  if (status === 400 || status === 422) return "validation";
  if (status === 413) return "payload-too-large";
  if (status === 429) return "rate-limit";
  return "server";
}

async function postJson<TReq, TRes>(
  url: string,
  stage: AgentId,
  payload: TReq,
  signal?: AbortSignal
): Promise<TRes> {
  let response: Response;
  try {
    response = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
      signal,
    });
  } catch (err) {
    if (err instanceof DOMException && err.name === "AbortError") {
      throw err;
    }
    throw new RouteUnavailableError(`Network error reaching ${url}`);
  }

  if (response.status === 404 || response.status === 405 || response.status === 501) {
    throw new RouteUnavailableError(`Endpoint ${url} unavailable (HTTP ${response.status})`);
  }

  if (!response.ok) {
    let errorMessage = `Request to ${url} failed with HTTP ${response.status}`;
    let retryAfterSeconds = parseRetryAfter(response.headers.get("Retry-After"));
    try {
      const body = (await response.json()) as {
        error?: string;
        message?: string;
        retryAfterSeconds?: number;
      };
      if (body.error || body.message) {
        errorMessage = body.error ?? body.message ?? errorMessage;
      }
      retryAfterSeconds = parseRetryAfter(
        response.headers.get("Retry-After"),
        body.retryAfterSeconds
      );
    } catch {
      // Keep default HTTP message
    }

    throw new PipelineApiError({
      message: errorMessage,
      status: response.status,
      kind: classifyHttpError(response.status),
      stage,
      endpoint: url,
      retryAfterSeconds,
    });
  }

  return (await response.json()) as TRes;
}

export async function runAuditPipeline(
  request: CollectRequest,
  callbacks: OrchestratorCallbacks,
  options?: { forceFallback?: boolean; signal?: AbortSignal }
): Promise<OrchestrationOutcome> {
  const signal = options?.signal;
  const fallbackBundle = buildFallbackStepResponses(request);
  const traces: AgentTraceStep[] = [];
  let usedFallback = Boolean(options?.forceFallback);
  let fallbackReason: FallbackReason = options?.forceFallback ? "manual" : null;
  let fallbackDetail: string | undefined = options?.forceFallback
    ? "Local Mock mode was selected manually by the operator."
    : undefined;

  if (options?.forceFallback && fallbackDetail) {
    callbacks.onFallbackTriggered?.("manual", fallbackDetail);
  }

  async function runStep<T>(
    stage: AgentId,
    liveCall: () => Promise<T & { trace: AgentTraceStep }>,
    fallbackResult: T & { trace: AgentTraceStep },
    simDelayMs: number
  ): Promise<T & { trace: AgentTraceStep }> {
    callbacks.onStageStart(stage);
    if (usedFallback) {
      await sleepAbortable(simDelayMs, signal);
      const trace = { ...fallbackResult.trace, timestamp: new Date().toISOString() };
      traces.push(trace);
      callbacks.onTrace(trace, "fallback");
      return { ...fallbackResult, trace };
    }

    try {
      const res = await liveCall();
      traces.push(res.trace);
      const stepMode: ExecutionMode = res.trace.status === "fallback" ? "fallback" : "live";
      callbacks.onTrace(res.trace, stepMode);
      return res;
    } catch (err) {
      if (err instanceof RouteUnavailableError) {
        usedFallback = true;
        fallbackReason = "unavailable";
        fallbackDetail = `${err.message} — switched to local fallback simulation.`;
        callbacks.onFallbackTriggered?.("unavailable", fallbackDetail);
        await sleepAbortable(simDelayMs, signal);
        const trace = { ...fallbackResult.trace, timestamp: new Date().toISOString() };
        traces.push(trace);
        callbacks.onTrace(trace, "fallback");
        return { ...fallbackResult, trace };
      }
      throw err;
    }
  }

  // 1. Collect + Static Scan
  const collectRes = await runStep<CollectResponse>(
    "collector",
    () => postJson<CollectRequest, CollectResponse>("/api/collect", "collector", request, signal),
    fallbackBundle.collect,
    320
  );
  callbacks.onCollectComplete?.(collectRes);

  // 2. OSV.dev CVE Lookup
  const osvRes = await runStep<OsvResponse>(
    "osv",
    () =>
      postJson<OsvRequest, OsvResponse>(
        "/api/osv",
        "osv",
        { dependencies: collectRes.dependencies },
        signal
      ),
    fallbackBundle.osv,
    340
  );

  // 3. Agent 1: Attack Surface & Stack Triage
  const triageRes = await runStep<TriageResult>(
    "triage",
    () =>
      postJson<TriageRequest, TriageResult>(
        "/api/agents/triage",
        "triage",
        {
          repoName: collectRes.repoName,
          files: collectRes.files,
          dependencies: collectRes.dependencies,
          staticFindings: collectRes.staticFindings,
        },
        signal
      ),
    fallbackBundle.triage,
    430
  );

  const triageWithoutTrace: Omit<TriageResult, "trace"> = {
    stack: triageRes.stack,
    entryPoints: triageRes.entryPoints,
    criticalFiles: triageRes.criticalFiles,
    attackSurfaceSummary: triageRes.attackSurfaceSummary,
  };
  callbacks.onPartialTriage?.(triageWithoutTrace);

  // 4. Agent 2: AppSec, IaC & Supply-Chain Auditor
  const auditRes = await runStep<AuditResponse>(
    "audit",
    () =>
      postJson<AuditRequest, AuditResponse>(
        "/api/agents/audit",
        "audit",
        {
          repoName: collectRes.repoName,
          files: collectRes.files,
          triage: triageWithoutTrace,
          staticFindings: collectRes.staticFindings,
          osvVulnerabilities: osvRes.vulnerabilities,
        },
        signal
      ),
    fallbackBundle.audit,
    520
  );

  // 5. Agent 3: Red Team Verifier
  const verifyRes = await runStep<VerifyResponse>(
    "verify",
    () =>
      postJson<VerifyRequest, VerifyResponse>(
        "/api/agents/verify",
        "verify",
        {
          repoName: collectRes.repoName,
          files: collectRes.files,
          findings: auditRes.findings,
        },
        signal
      ),
    fallbackBundle.verify,
    460
  );

  // 6. Agent 4: Patch Architect & Posture Scoring
  const remediateRes = await runStep<RemediateResponse>(
    "remediate",
    () =>
      postJson<RemediateRequest, RemediateResponse>(
        "/api/agents/remediate",
        "remediate",
        {
          repoName: collectRes.repoName,
          files: collectRes.files,
          verifiedFindings: verifyRes.verifiedFindings,
          rejectedFindings: verifyRes.rejectedFindings,
          triage: triageWithoutTrace,
        },
        signal
      ),
    fallbackBundle.remediate,
    480
  );

  const snapshot: FullAuditSnapshot = {
    repoName: collectRes.repoName,
    sourceUrl: collectRes.sourceUrl,
    createdAt: new Date().toISOString(),
    stats: collectRes.stats,
    dependencies: collectRes.dependencies,
    osvVulnerabilities: osvRes.vulnerabilities,
    triage: triageWithoutTrace,
    rejectedFindings: verifyRes.rejectedFindings,
    posture: remediateRes.posture,
    findings: remediateRes.findings,
    markdownReport: remediateRes.markdownReport,
    traces,
  };

  return {
    snapshot,
    staticFindings: collectRes.staticFindings,
    mode: usedFallback ? "fallback" : "live",
    fallbackReason,
    fallbackDetail,
  };
}
