import { runRemediateAgent } from "@/lib/agents";
import { handleValidatedPost } from "@/lib/apiUtils";
import { RemediateRequestSchema } from "@/lib/schemas";

export const maxDuration = 60;

export async function POST(request: Request) {
  return handleValidatedPost(request, {
    routeTag: "agents-remediate",
    schema: RemediateRequestSchema,
    maxRequests: 30,
    handler: runRemediateAgent,
  });
}
