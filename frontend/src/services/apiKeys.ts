import { z } from "zod";
import type { components } from "./api.generated";
import { fetchCsrfToken } from "./auth";
import { responseMeta } from "./contracts";

export const keyScope = z.enum(["organization.read", "members.read", "audit.read"]);
const key = z.object({
  id: z.uuid(), creator_membership_id: z.uuid(), name: z.string(), prefix: z.string(),
  scopes: z.array(keyScope).min(1).max(3), revision: z.number().int().positive(),
  created_at: z.iso.datetime({ offset: true }), expires_at: z.iso.datetime({ offset: true }),
});
const issued = z.object({
  data: z.object({ key, secret: z.string().regex(/^qpk_[0-9a-f]{32}_[0-9a-f]{32}_[A-Za-z0-9_-]{43}$/) }),
  meta: responseMeta,
});
export type KeyMetadata = components["schemas"]["KeyData"];
export type IssuedKey = components["schemas"]["KeyIssued"];

class KeyApiError extends Error {
  constructor(status: number) {
    super(status === 401 ? "Your session is no longer valid. Sign in again."
      : status === 403 ? "Your current access does not permit this key operation. Only the original creator can rotate a key."
      : status === 409 ? "The key revision or organization inventory changed. Refresh the list before retrying."
      : status === 429 ? "Too many changes. Wait a minute before trying again."
      : "The API-key service could not complete this operation.");
  }
}

export function keyMessage(error: unknown): string {
  return error instanceof KeyApiError ? error.message
    : "Cannot reach the API-key service or validate its response.";
}

export async function fetchKeys(signal?: AbortSignal): Promise<KeyMetadata[]> {
  const response = await fetch("/api/v1/api-keys", { credentials: "same-origin", signal });
  if (!response.ok) throw new KeyApiError(response.status);
  return z.object({ data: z.object({ items: z.array(key).max(100) }), meta: responseMeta })
    .parse(await response.json()).data.items;
}

async function mutate(method: string, suffix: string, signal: AbortSignal, payload?: unknown): Promise<Response> {
  const csrf = await fetchCsrfToken(signal);
  const response = await fetch(`/api/v1/api-keys${suffix}`, {
    method, signal, credentials: "same-origin",
    headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
    body: payload === undefined ? undefined : JSON.stringify(payload),
  });
  if (!response.ok) throw new KeyApiError(response.status);
  return response;
}

export async function createKey(payload: components["schemas"]["KeyCreate"], signal: AbortSignal): Promise<IssuedKey> {
  return issued.parse(await (await mutate("POST", "", signal, payload)).json()).data;
}

export async function rotateKey(metadata: KeyMetadata, signal: AbortSignal): Promise<IssuedKey> {
  return issued.parse(await (await mutate("POST", `/${encodeURIComponent(metadata.id)}/rotate`,
    signal, { expected_revision: metadata.revision })).json()).data;
}

export async function revokeKey(id: string, signal: AbortSignal): Promise<void> {
  const response = await mutate("DELETE", `/${encodeURIComponent(id)}`, signal);
  if (response.status !== 204) throw new KeyApiError(response.status);
}
