import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { afterEach, expect, it, vi } from "vitest";
import { Sources } from "../src/components/Sources";
import type { SourceMetadata } from "../src/services/sources";

const userId = "10000000-0000-4000-8000-000000000001";
const organizationId = "10000000-0000-4000-8000-000000000002";
const sourceId = "10000000-0000-4000-8000-000000000003";
const versionId = "10000000-0000-4000-8000-000000000004";
const meta = { request_id: "35042fe2-e649-4d19-8aba-e902312bc755", next_cursor: null };
function response(data: unknown, status = 200) {
  return new Response(JSON.stringify({ data, meta }), { status });
}
function mount(enabled = true, role = "ADMIN", failureStatus = 0) {
  let metadata: SourceMetadata | null = null;
  const fetch = vi.fn().mockImplementation((url: string, options?: RequestInit) => {
    if (url.endsWith("/platform")) return Promise.resolve(response({
      name: "QueryPilot", version: "0.1.0", milestone: "foundation", analytics_available: false,
      authentication_available: true, source_registration_available: enabled,
    }));
    if (url.endsWith("/me")) return Promise.resolve(response({
      user_id: userId, organization_id: organizationId, organization_name: "Synthetic workspace", role,
    }));
    if (url.endsWith("/csrf")) return Promise.resolve(response({ csrf_token: "x".repeat(43) }));
    if (options?.method) {
      if (failureStatus) return Promise.resolve(response(null, failureStatus));
      metadata = {
        id: sourceId, name: "Synthetic source", dialect: "postgresql", connection_state: "unverified",
        revision: (metadata?.revision ?? 0) + 1, credential_version_id: versionId,
        created_at: "2026-01-01T00:00:00Z",
        revoked_at: options.method === "DELETE" ? "2026-01-02T00:00:00Z" : null,
      };
      return Promise.resolve(response(metadata, url.endsWith("/data-sources") ? 201 : 200));
    }
    return Promise.resolve(response({ items: metadata ? [metadata] : [] }));
  });
  vi.stubGlobal("fetch", fetch);
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const view = render(<QueryClientProvider client={client}><MemoryRouter><Sources /></MemoryRouter></QueryClientProvider>);
  return { client, fetch, ...view };
}
afterEach(() => vi.unstubAllGlobals());

async function fillRegistration() {
  const user = userEvent.setup();
  await user.click(await screen.findByLabelText("Source name", {}, { timeout: 5000 }));
  await user.paste("Synthetic source");
  await user.click(screen.getByLabelText("Database hostname"));
  await user.paste("db.example.com");
  await user.click(screen.getByLabelText("Database name"));
  await user.paste("synthetic");
  await user.click(screen.getByLabelText("Source username"));
  await user.paste("synthetic_reader");
  await user.click(screen.getByLabelText("Source password"));
  await user.paste("synthetic_secret");
  return user;
}

it("registers unverified metadata, clears credentials and never caches the secret-bearing request", async () => {
  const { client, fetch } = mount();
  const user = await fillRegistration();
  await user.click(screen.getByRole("button", { name: "Register unverified source" }));
  expect(await screen.findByRole("heading", { name: "Synthetic source" })).toBeVisible();
  expect(screen.getByLabelText("Source username")).toHaveValue("");
  expect(screen.getByLabelText("Source password")).toHaveValue("");
  expect(screen.getByText("Unverified - no connection tested")).toBeVisible();
  expect(JSON.stringify(client.getQueryCache().getAll().map((query) => query.state))).not.toContain("synthetic_secret");
  expect(client.getMutationCache().getAll()).toHaveLength(0);
  const created = fetch.mock.calls.find(([, options]) => options?.method === "POST");
  expect(created?.[1]).toMatchObject({
    headers: { "X-CSRF-Token": "x".repeat(43) },
    body: JSON.stringify({
      name: "Synthetic source", host: "db.example.com", port: 5432, database_name: "synthetic",
      credentials: { username: "synthetic_reader", password: "synthetic_secret" },
    }),
  });
});

it.each([409, 503])("keeps response %s as a failure, clears credentials and does not retry automatically", async (status) => {
  const { fetch } = mount(true, "ADMIN", status);
  const user = await fillRegistration();
  await user.click(screen.getByRole("button", { name: "Register unverified source" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("not retried automatically");
  expect(screen.getByLabelText("Source password")).toHaveValue("");
  expect(screen.queryByText("Source metadata saved. No connection or query was executed.")).not.toBeInTheDocument();
  expect(fetch.mock.calls.filter(([, options]) => options?.method === "POST")).toHaveLength(1);
});

it("uses the current revision for rotation/revocation and never presents the source as connected", async () => {
  const { fetch } = mount();
  const user = await fillRegistration();
  await user.click(screen.getByRole("button", { name: "Register unverified source" }));
  await user.click(await screen.findByRole("button", { name: "Rotate Synthetic source credentials" }));
  const card = within(screen.getByRole("article"));
  await user.click(card.getByLabelText("Source username"));
  await user.paste("replacement_reader");
  await user.click(card.getByLabelText("Source password"));
  await user.paste("replacement_secret");
  await user.click(card.getByRole("button", { name: "Replace source credentials" }));
  await waitFor(() => expect(within(screen.getByRole("article")).getByText(/revision 2/)).toBeVisible());
  const rotated = fetch.mock.calls.find(([url]) => url.endsWith("/credentials"));
  expect(rotated?.[1]?.body).toBe(JSON.stringify({
    expected_revision: 1, credentials: { username: "replacement_reader", password: "replacement_secret" },
  }));
  await user.click(within(screen.getByRole("article")).getByRole("button", { name: "Revoke Synthetic source" }));
  expect(await screen.findByText("Revoked")).toBeVisible();
  expect(fetch.mock.calls.some(([url, options]) => options?.method === "DELETE" && url.endsWith("expected_revision=2"))).toBe(true);
});

it("does not fetch source inventory or request credentials when the runtime gate is disabled", async () => {
  const { fetch } = mount(false);
  expect(await screen.findByRole("heading", { name: "Source registration is disabled" })).toBeVisible();
  expect(fetch.mock.calls.some(([url]) => url.includes("/data-sources") || url.endsWith("/me"))).toBe(false);
  expect(screen.queryByLabelText("Source password")).not.toBeInTheDocument();
});

it("does not fetch source inventory for a viewer", async () => {
  const { fetch } = mount(true, "VIEWER");
  expect(await screen.findByText("Only current administrators can manage source credentials.")).toBeVisible();
  expect(fetch.mock.calls.some(([url]) => url.includes("/data-sources"))).toBe(false);
});
