import { runAuditAgent } from "@/lib/agents";
import { handleValidatedPost } from "@/lib/apiUtils";
import { AuditRequestSchema } from "@/lib/schemas";

export const maxDuration = 60;

export async function POST(request: Request) {
  return handleValidatedPost(request, {
    routeTag: "agents-audit",
    schema: AuditRequestSchema,
    maxRequests: 30,
    handler: runAuditAgent,
  });
}
