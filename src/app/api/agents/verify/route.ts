import { runVerifyAgent } from "@/lib/agents";
import { handleValidatedPost } from "@/lib/apiUtils";
import { VerifyRequestSchema } from "@/lib/schemas";

export const maxDuration = 60;

export async function POST(request: Request) {
  return handleValidatedPost(request, {
    routeTag: "agents-verify",
    schema: VerifyRequestSchema,
    maxRequests: 30,
    handler: runVerifyAgent,
  });
}
