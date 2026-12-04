import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it, vi } from "vitest";
import { APIKeys } from "../src/components/APIKeys";
import type { KeyMetadata } from "../src/services/apiKeys";

const userId = "10000000-0000-4000-8000-000000000001";
const organizationId = "10000000-0000-4000-8000-000000000002";
const memberId = "10000000-0000-4000-8000-000000000003";
const keyId = "10000000-0000-4000-8000-000000000004";
const secret = `qpk_${keyId.replaceAll("-", "")}_${organizationId.replaceAll("-", "")}_${"s".repeat(43)}`;
const meta = { request_id: "35042fe2-e649-4d19-8aba-e902312bc755", next_cursor: null };
function response(data: unknown, status = 200) {
  return new Response(status === 204 ? null : JSON.stringify({ data, meta }), { status });
}
function mount(createStatus = 201) {
  let metadata: KeyMetadata | null = null;
  const fetch = vi.fn().mockImplementation((url: string, options?: RequestInit) => {
    if (url.endsWith("/csrf")) return Promise.resolve(response({ csrf_token: "x".repeat(43) }));
    if (options?.method === "POST") {
      if (createStatus !== 201) return Promise.resolve(response(null, createStatus));
      metadata = {
        id: keyId, creator_membership_id: memberId, name: "Synthetic key", prefix: "qpk_10000000",
        scopes: ["organization.read"], revision: url.endsWith("/rotate") ? 2 : 1,
        created_at: "2026-01-01T00:00:00Z", expires_at: "2026-01-31T00:00:00Z",
      };
      return Promise.resolve(response({ key: metadata, secret }, url.endsWith("/rotate") ? 200 : 201));
    }
    if (options?.method === "DELETE") {
      metadata = null;
      return Promise.resolve(response(null, 204));
    }
    return Promise.resolve(response({ items: metadata ? [metadata] : [] }));
  });
  vi.stubGlobal("fetch", fetch);
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const view = render(<QueryClientProvider client={client}><APIKeys userId={userId} organizationId={organizationId} /></QueryClientProvider>);
  return { client, fetch, ...view };
}
afterEach(() => vi.unstubAllGlobals());

it("keeps issued secrets out of all query/mutation caches, then discards them", async () => {
  const { client, fetch, unmount } = mount();
  const user = userEvent.setup();
  await user.type(screen.getByLabelText("Key name"), "Synthetic key");
  await user.click(screen.getByRole("button", { name: "Create read-only key" }));
  expect(await screen.findByLabelText("New API key secret")).toHaveValue(secret);
  await waitFor(() => expect(screen.getByRole("button", { name: "Rotate Synthetic key" })).toBeEnabled());
  expect(JSON.stringify(client.getQueryCache().getAll().map((query) => query.state))).not.toContain(secret);
  expect(client.getMutationCache().getAll()).toHaveLength(0);
  const created = fetch.mock.calls.find(([, options]) => options?.method === "POST");
  expect(created?.[1]).toMatchObject({
    headers: { "X-CSRF-Token": "x".repeat(43) },
    body: JSON.stringify({ name: "Synthetic key", scopes: ["organization.read"], lifetime_days: 30 }),
  });
  await user.click(screen.getByRole("button", { name: "Dismiss secret" }));
  expect(screen.queryByLabelText("New API key secret")).not.toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Rotate Synthetic key" }));
  expect(await screen.findByLabelText("New API key secret")).toHaveValue(secret);
  const rotated = fetch.mock.calls.find(([url]) => url.endsWith("/rotate"));
  expect(rotated?.[1]?.body).toBe(JSON.stringify({ expected_revision: 1 }));
  unmount();
  expect(screen.queryByDisplayValue(secret)).not.toBeInTheDocument();
  expect(JSON.stringify(client.getQueryCache().getAll().map((query) => query.state))).not.toContain(secret);
});

it.each([409, 204])("does not invent issuance on response %s or retry the mutation", async (status) => {
  const { fetch } = mount(status);
  const user = userEvent.setup();
  await user.type(screen.getByLabelText("Key name"), "Synthetic key");
  await user.click(screen.getByRole("button", { name: "Create read-only key" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("outcome is uncertain");
  expect(screen.queryByLabelText("New API key secret")).not.toBeInTheDocument();
  expect(fetch.mock.calls.filter(([, options]) => options?.method === "POST")).toHaveLength(1);
});

it("clears the disclosure before revoking and refreshes the metadata list", async () => {
  mount();
  const user = userEvent.setup();
  await user.type(screen.getByLabelText("Key name"), "Synthetic key");
  await user.click(screen.getByRole("button", { name: "Create read-only key" }));
  await screen.findByLabelText("New API key secret");
  await user.click(await screen.findByRole("button", { name: "Revoke Synthetic key" }));
  expect(await screen.findByText("Key revoked.")).toBeVisible();
  expect(await screen.findByText("No unrevoked, unexpired keys.")).toBeVisible();
  expect(screen.queryByLabelText("New API key secret")).not.toBeInTheDocument();
});
