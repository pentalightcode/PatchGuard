import { NextResponse } from "next/server";
import { GROQ_MODEL_CASCADE } from "@/lib/groq";

export async function GET() {
  return NextResponse.json({
    ok: true,
    service: "PatchGuard SecOps Pipeline",
    groqConfigured: Boolean(process.env.GROQ_API_KEY?.trim()),
    githubTokenConfigured: Boolean(process.env.GITHUB_TOKEN?.trim()),
    models: GROQ_MODEL_CASCADE,
    timestamp: new Date().toISOString(),
  });
}
