import { NextResponse } from "next/server";
import { z } from "zod";
import {
  SecurityValidationError,
  checkRateLimit,
  getClientIp,
} from "@/lib/security";

const MAX_BODY_BYTES = 1_500_000;

export function enforceApiRateLimit(
  request: Request,
  routeTag: string,
  maxRequests = 30,
  windowMs = 60_000
): NextResponse | null {
  const ip = getClientIp(request);
  const result = checkRateLimit(`${routeTag}:${ip}`, maxRequests, windowMs);
  if (result.allowed) {
    return null;
  }

  const retryAfterSec = Math.max(
    1,
    Math.ceil((result.resetAt - Date.now()) / 1000)
  );
  return NextResponse.json(
    {
      error: "Rate limit exceeded for PatchGuard API. Please retry shortly.",
      retryAfterSeconds: retryAfterSec,
    },
    {
      status: 429,
      headers: {
        "Retry-After": String(retryAfterSec),
      },
    }
  );
}

export async function handleValidatedPost<TInput, TOutput>(
  request: Request,
  options: {
    routeTag: string;
    schema: z.ZodType<TInput>;
    maxRequests?: number;
    windowMs?: number;
    handler: (data: TInput) => Promise<TOutput>;
  }
): Promise<NextResponse> {
  const rateLimited = enforceApiRateLimit(
    request,
    options.routeTag,
    options.maxRequests ?? 30,
    options.windowMs ?? 60_000
  );
  if (rateLimited) return rateLimited;

  const contentLengthHeader = request.headers.get("content-length");
  if (contentLengthHeader) {
    const len = Number(contentLengthHeader);
    if (!Number.isNaN(len) && len > MAX_BODY_BYTES) {
      return NextResponse.json(
        { error: "Request payload exceeds 1.5 MB limit." },
        { status: 413 }
      );
    }
  }

  let rawBody: unknown;
  try {
    const rawText = await request.text();
    if (Buffer.byteLength(rawText, "utf8") > MAX_BODY_BYTES) {
      return NextResponse.json(
        { error: "Request payload exceeds 1.5 MB limit." },
        { status: 413 }
      );
    }
    rawBody = JSON.parse(rawText);
  } catch {
    return NextResponse.json(
      { error: "Malformed JSON request body." },
      { status: 400 }
    );
  }

  const parsed = options.schema.safeParse(rawBody);
  if (!parsed.success) {
    const details = parsed.error.issues
      .slice(0, 4)
      .map((issue) => `${issue.path.join(".") || "body"}: ${issue.message}`)
      .join("; ");
    return NextResponse.json(
      { error: `Invalid request payload: ${details}` },
      { status: 400 }
    );
  }

  try {
    const result = await options.handler(parsed.data);
    return NextResponse.json(result, { status: 200 });
  } catch (err) {
    if (err instanceof SecurityValidationError) {
      if (err.statusCode === 429) {
        return NextResponse.json(
          { error: err.message, retryAfterSeconds: 60 },
          { status: 429, headers: { "Retry-After": "60" } }
        );
      }
      return NextResponse.json(
        { error: err.message },
        { status: err.statusCode }
      );
    }
    const safeMsg =
      err instanceof Error ? err.message : "Unexpected backend error";
    console.error(`[PatchGuard:${options.routeTag}]`, safeMsg);
    return NextResponse.json(
      { error: "Failed to process audit stage." },
      { status: 500 }
    );
  }
}
