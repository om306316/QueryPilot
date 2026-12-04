import { z } from "zod";
import type { components } from "./api.generated";
import { fetchCsrfToken } from "./auth";
import { responseMeta } from "./contracts";

const source = z.object({
  id: z.uuid(), name: z.string(), dialect: z.literal("postgresql"),
  revision: z.number().int().positive(), credential_version_id: z.uuid(),
  created_at: z.iso.datetime({ offset: true }), revoked_at: z.iso.datetime({ offset: true }).nullable(),
  connection_state: z.literal("unverified"),
});
const sourceResponse = z.object({ data: source, meta: responseMeta });
export type SourceMetadata = components["schemas"]["SourceData"];
export type SourceRegistration = components["schemas"]["PostgresSourceRegistration"];
export type SourceCredentials = components["schemas"]["PostgresCredentials"];

class SourceApiError extends Error {
  constructor(status: number) {
    super(status === 401 ? "Your session is no longer valid. Sign in again."
      : status === 403 ? "Source access or the configured endpoint policy denied this operation."
      : status === 409 ? "Source revision or storage quota conflict. Refresh the list before retrying."
      : status === 422 ? "The source configuration is invalid."
      : status === 429 ? "Too many changes. Wait a minute before trying again."
      : "Source registration or credential protection is unavailable.");
  }
}
export function sourceMessage(error: unknown): string {
  return error instanceof SourceApiError ? error.message
    : "Cannot reach the source service or validate its response.";
}

export async function fetchSources(signal?: AbortSignal): Promise<SourceMetadata[]> {
  const response = await fetch("/api/v1/data-sources", { signal, credentials: "same-origin" });
  if (!response.ok) throw new SourceApiError(response.status);
  return z.object({ data: z.object({ items: z.array(source).max(50) }), meta: responseMeta })
    .parse(await response.json()).data.items;
}

async function change(method: string, suffix: string, signal: AbortSignal, payload?: unknown): Promise<SourceMetadata> {
  const csrf = await fetchCsrfToken(signal);
  const response = await fetch(`/api/v1/data-sources${suffix}`, {
    method, signal, credentials: "same-origin",
    headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
    body: payload === undefined ? undefined : JSON.stringify(payload),
  });
  if (!response.ok) throw new SourceApiError(response.status);
  return sourceResponse.parse(await response.json()).data;
}

export function registerSource(payload: SourceRegistration, signal: AbortSignal): Promise<SourceMetadata> {
  return change("POST", "", signal, payload);
}
export function rotateSource(metadata: SourceMetadata, credentials: SourceCredentials, signal: AbortSignal): Promise<SourceMetadata> {
  return change("POST", `/${encodeURIComponent(metadata.id)}/credentials`, signal, {
    expected_revision: metadata.revision, credentials,
  });
}
export function revokeSource(metadata: SourceMetadata, signal: AbortSignal): Promise<SourceMetadata> {
  return change("DELETE", `/${encodeURIComponent(metadata.id)}?expected_revision=${metadata.revision}`, signal);
}
