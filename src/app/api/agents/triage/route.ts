import { runTriageAgent } from "@/lib/agents";
import { handleValidatedPost } from "@/lib/apiUtils";
import { TriageRequestSchema } from "@/lib/schemas";

export const maxDuration = 60;

export async function POST(request: Request) {
  return handleValidatedPost(request, {
    routeTag: "agents-triage",
    schema: TriageRequestSchema,
    maxRequests: 30,
    handler: runTriageAgent,
  });
}
