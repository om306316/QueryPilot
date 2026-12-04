import { z } from "zod";
import type { components } from "./api.generated";
import { responseMeta } from "./contracts";

const identity = z.object({
  data: z.object({
    user_id: z.uuid(),
    organization_id: z.uuid(),
    organization_name: z.string(),
    role: z.enum(["ADMIN", "ANALYST", "VIEWER"]),
  }),
  meta: responseMeta,
});
const csrf = z.object({ data: z.object({ csrf_token: z.string().length(43) }), meta: responseMeta });

export type Identity = components["schemas"]["IdentityData"];
export const loginSchema = z.object({
  email: z.email().max(254),
  password: z.string().min(1, "Enter your password.").max(128),
  organization_id: z.uuid("Enter your organization UUID."),
});
export const registrationSchema = z.object({
  email: z.email().max(254),
  password: z.string().min(15, "Use at least 15 characters.").max(128),
  organization_name: z.string().trim().min(1, "Enter an organization name.").max(120),
});
export const passwordChangeSchema = z.object({
  current_password: z.string().min(1, "Enter your current password.").max(128),
  new_password: z.string().min(15, "Use at least 15 characters.").max(128),
});

export class AuthApiError extends Error {
  constructor(public readonly status: number) {
    super(status === 401 ? "Sign-in failed or your session is no longer valid."
      : status === 403 ? "The security check failed. Retry from the configured application origin."
      : status === 409 ? "This account could not be created. Try signing in instead."
      : status === 429 ? "Too many attempts. Wait a minute before trying again."
      : status === 503 ? "Authentication is temporarily unavailable. No request was allowed without abuse controls."
      : "The authentication request could not be completed.");
  }
}

export async function fetchIdentity(signal?: AbortSignal): Promise<Identity | null> {
  const response = await fetch("/api/v1/auth/me", { credentials: "same-origin", signal });
  if (response.status === 401) return null;
  if (!response.ok) throw new AuthApiError(response.status);
  return identity.parse(await response.json()).data;
}

export async function fetchCsrfToken(signal?: AbortSignal): Promise<string> {
  const csrfResponse = await fetch("/api/v1/auth/csrf", { credentials: "same-origin", signal });
  if (!csrfResponse.ok) throw new AuthApiError(csrfResponse.status);
  const { data } = csrf.parse(await csrfResponse.json());
  return data.csrf_token;
}

async function mutate(path: string, payload?: unknown): Promise<Response> {
  const token = await fetchCsrfToken();
  const response = await fetch(`/api/v1/auth/${path}`, {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", "X-CSRF-Token": token },
    body: payload === undefined ? undefined : JSON.stringify(payload),
  });
  if (!response.ok) throw new AuthApiError(response.status);
  return response;
}

export async function signIn(payload: z.infer<typeof loginSchema>): Promise<Identity> {
  return identity.parse(await (await mutate("login", payload)).json()).data;
}

export async function registerAccount(payload: z.infer<typeof registrationSchema>): Promise<Identity> {
  return identity.parse(await (await mutate("register", payload)).json()).data;
}

// Refresh is user-initiated, single-flight per tab, and never automatically retried.
let refreshInFlight: Promise<Identity> | undefined;
export function refreshSession(): Promise<Identity> {
  refreshInFlight ??= mutate("refresh")
    .then(async (response) => identity.parse(await response.json()).data)
    .finally(() => { refreshInFlight = undefined; });
  return refreshInFlight;
}

export async function signOut(): Promise<void> {
  await mutate("logout");
}

export async function signOutEverywhere(): Promise<void> {
  await mutate("logout-all");
}

export async function changePassword(payload: z.infer<typeof passwordChangeSchema>): Promise<void> {
  await mutate("password", payload);
}

export function authMessage(error: unknown): string {
  return error instanceof AuthApiError ? error.message
    : "Cannot reach authentication or validate its response. Check your session before continuing.";
}
