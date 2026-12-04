import { handleValidatedPost } from "@/lib/apiUtils";
import { collectAndScan } from "@/lib/collector";
import { CollectRequestSchema } from "@/lib/schemas";

export const maxDuration = 60;

export async function POST(request: Request) {
  return handleValidatedPost(request, {
    routeTag: "collect",
    schema: CollectRequestSchema,
    maxRequests: 25,
    handler: collectAndScan,
  });
}
