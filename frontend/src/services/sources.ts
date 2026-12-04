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
const sourceGrant = z.object({
  id: z.uuid(), source_id: z.uuid(), membership_id: z.uuid(),
  scope: z.enum(["catalog.read", "query.execute"]), enabled: z.boolean(),
  revision: z.number().int().positive(), membership_revision: z.number().int().positive(),
  source_revision: z.number().int().positive(),
});
export type SourceMetadata = components["schemas"]["SourceData"];
export type SourceRegistration = components["schemas"]["PostgresSourceRegistration"];
export type SourceCredentials = components["schemas"]["PostgresCredentials"];
export type SourceGrant = components["schemas"]["SourceGrantData"];
export type SourceGrantInput = components["schemas"]["SourceGrantInput"];

class SourceApiError extends Error {
  constructor(status: number) {
    super(status === 401 ? "Your session is no longer valid. Sign in again."
      : status === 403 ? "Source access or the configured endpoint policy denied this operation."
      : status === 409 ? "Source, membership or grant revision, or storage quota conflict. Refresh before retrying."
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

async function change(method: string, suffix: string, signal: AbortSignal, payload?: unknown): Promise<unknown> {
  const csrf = await fetchCsrfToken(signal);
  const response = await fetch(`/api/v1/data-sources${suffix}`, {
    method, signal, credentials: "same-origin",
    headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
    body: payload === undefined ? undefined : JSON.stringify(payload),
  });
  if (!response.ok) throw new SourceApiError(response.status);
  return response.json();
}

export async function registerSource(payload: SourceRegistration, signal: AbortSignal): Promise<SourceMetadata> {
  return sourceResponse.parse(await change("POST", "", signal, payload)).data;
}
export async function rotateSource(metadata: SourceMetadata, credentials: SourceCredentials, signal: AbortSignal): Promise<SourceMetadata> {
  return sourceResponse.parse(await change("POST", `/${encodeURIComponent(metadata.id)}/credentials`, signal, {
    expected_revision: metadata.revision, credentials,
  })).data;
}
export async function revokeSource(metadata: SourceMetadata, signal: AbortSignal): Promise<SourceMetadata> {
  return sourceResponse.parse(await change("DELETE", `/${encodeURIComponent(metadata.id)}?expected_revision=${metadata.revision}`, signal)).data;
}
export async function fetchSourceGrants(sourceId: string, signal?: AbortSignal): Promise<SourceGrant[]> {
  const response = await fetch(`/api/v1/data-sources/${encodeURIComponent(sourceId)}/grants`, {
    signal, credentials: "same-origin",
  });
  if (!response.ok) throw new SourceApiError(response.status);
  return z.object({ data: z.object({ items: z.array(sourceGrant).max(1000) }), meta: responseMeta })
    .parse(await response.json()).data.items;
}
export async function changeSourceGrant(sourceId: string, payload: SourceGrantInput, signal: AbortSignal): Promise<SourceGrant> {
  return z.object({ data: sourceGrant, meta: responseMeta })
    .parse(await change("POST", `/${encodeURIComponent(sourceId)}/grants`, signal, payload)).data;
}
