import { z } from "zod";
import type { components } from "./api.generated";
import { responseMeta } from "./contracts";

const platform = z.object({
  data: z.object({
    name: z.literal("QueryPilot"),
    version: z.string(),
    milestone: z.literal("foundation"),
    analytics_available: z.literal(false),
    authentication_available: z.boolean(),
    source_registration_available: z.boolean(),
    catalog_metadata_available: z.boolean().default(false),
    question_submission_available: z.boolean().default(false),
    intake_registration_available: z.boolean().default(false),
    semantic_catalog_available: z.boolean().default(false),
  }),
  meta: responseMeta,
});
const health = z.object({
  data: z.object({ status: z.enum(["ready", "not_ready"]) }),
  meta: responseMeta,
});

export async function fetchPlatform(signal?: AbortSignal): Promise<components["schemas"]["PlatformData"]> {
  const response = await fetch("/api/v1/platform", { signal, credentials: "same-origin" });
  if (!response.ok) throw new Error("The platform API is unavailable.");
  return platform.parse(await response.json()).data;
}

export async function fetchReadiness(signal?: AbortSignal) {
  const response = await fetch("/health/ready", { signal, credentials: "same-origin" });
  if (!response.ok && response.status !== 503) {
    throw new Error("Could not check service readiness.");
  }
  const payload = health.parse(await response.json());
  if ((response.status === 503) !== (payload.data.status === "not_ready")) {
    throw new Error("The readiness response is inconsistent.");
  }
  return payload.data.status;
}
