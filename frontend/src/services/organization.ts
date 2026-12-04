import { z } from "zod";
import type { components } from "./api.generated";
import { responseMeta } from "./contracts";
import { fetchCsrfToken } from "./auth";

const organization = z.object({
  data: z.object({ id: z.uuid(), name: z.string(), created_at: z.iso.datetime({ offset: true }) }),
  meta: responseMeta,
});
const member = z.object({
  id: z.uuid(), user_id: z.uuid(), role: z.enum(["ADMIN", "ANALYST", "VIEWER"]), enabled: z.boolean(),
  revision: z.number().int().positive(),
});
const members = z.object({
  data: z.object({
    items: z.array(member),
    has_more: z.boolean(),
  }),
  meta: responseMeta,
});
const audit = z.object({
  data: z.object({
    items: z.array(z.object({
      id: z.uuid(), actor_membership_id: z.uuid(), action: z.string(), outcome: z.string(),
      resource_id: z.uuid().nullable(), created_at: z.iso.datetime({ offset: true }),
    })),
    has_more: z.boolean(),
  }),
  meta: responseMeta,
});

export class OrganizationApiError extends Error {
  constructor(status: number) {
    super(status === 401 ? "Your session is no longer valid. Sign in again."
      : status === 403 ? "Your current permissions do not allow this organization view."
      : status === 409 ? "Membership changed or this would remove the last active administrator. Refresh members before retrying."
      : status === 429 ? "Too many changes. Wait a minute before trying again."
      : "The organization service is unavailable.");
  }
}

async function read(path: string, signal?: AbortSignal): Promise<unknown> {
  const response = await fetch(`/api/v1/organizations/current${path}`, {
    credentials: "same-origin", signal,
  });
  if (!response.ok) throw new OrganizationApiError(response.status);
  return response.json();
}

export async function fetchOrganization(signal?: AbortSignal): Promise<components["schemas"]["OrganizationData"]> {
  return organization.parse(await read("", signal)).data;
}
export async function fetchMembers(signal?: AbortSignal): Promise<components["schemas"]["MembersPreview"]> {
  return members.parse(await read("/members/preview", signal)).data;
}
export async function fetchAudit(signal?: AbortSignal): Promise<components["schemas"]["AuditPreview"]> {
  return audit.parse(await read("/audit/recent", signal)).data;
}

export async function updateMember(id: string, payload: components["schemas"]["MemberUpdate"]): Promise<components["schemas"]["MemberData"]> {
  const token = await fetchCsrfToken();
  const response = await fetch(`/api/v1/organizations/current/members/${encodeURIComponent(id)}`, {
    method: "PATCH", credentials: "same-origin",
    headers: { "Content-Type": "application/json", "X-CSRF-Token": token },
    body: JSON.stringify(payload),
  });
  if (!response.ok) throw new OrganizationApiError(response.status);
  return z.object({ data: member, meta: responseMeta }).parse(await response.json()).data;
}

export function organizationMessage(error: unknown): string {
  return error instanceof OrganizationApiError ? error.message
    : "Cannot reach the organization service or validate its response.";
}
