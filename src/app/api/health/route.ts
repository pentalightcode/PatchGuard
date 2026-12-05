import { NextResponse } from "next/server";
import { enforceApiRateLimit } from "@/lib/apiUtils";
import { GROQ_MODEL_CASCADE } from "@/lib/groq";

export async function GET(request?: Request) {
  if (request) {
    const rateLimited = enforceApiRateLimit(request, "health", 60, 60_000);
    if (rateLimited) return rateLimited;
  }

  return NextResponse.json({
    ok: true,
    service: "PatchGuard SecOps Pipeline",
    groqConfigured: Boolean(process.env.GROQ_API_KEY?.trim()),
    githubTokenConfigured: Boolean(process.env.GITHUB_TOKEN?.trim()),
    models: GROQ_MODEL_CASCADE,
    timestamp: new Date().toISOString(),
  });
}
