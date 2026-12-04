import { handleValidatedPost } from "@/lib/apiUtils";
import { queryOsvVulnerabilities } from "@/lib/osv";
import { OsvRequestSchema } from "@/lib/schemas";

export const maxDuration = 60;

export async function POST(request: Request) {
  return handleValidatedPost(request, {
    routeTag: "osv",
    schema: OsvRequestSchema,
    maxRequests: 35,
    handler: queryOsvVulnerabilities,
  });
}
