import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { afterEach, expect, it, vi } from "vitest";
import { Organization } from "../src/components/Organization";

const userId = "10000000-0000-4000-8000-000000000001";
const organizationId = "10000000-0000-4000-8000-000000000002";
const memberId = "10000000-0000-4000-8000-000000000003";
const meta = { request_id: "35042fe2-e649-4d19-8aba-e902312bc755", next_cursor: null };
function response(data: unknown, status = 200) {
  return new Response(JSON.stringify({ data, meta }), { status });
}
function mount(role: "ADMIN" | "VIEWER", denied = false, mutationStatus = 200) {
  const fetch = vi.fn().mockImplementation((url: string, options?: RequestInit) => {
    if (url.endsWith("/csrf")) return Promise.resolve(response({ csrf_token: "x".repeat(43) }));
    if (options?.method === "PATCH") {
      if (mutationStatus === 200) role = "VIEWER";
      return Promise.resolve(response({
        id: memberId, user_id: userId, role: "VIEWER", enabled: true, revision: 2,
      }, mutationStatus));
    }
    if (url.endsWith("/platform")) return Promise.resolve(response({
      name: "QueryPilot", version: "0.1.0", milestone: "foundation",
      analytics_available: false, authentication_available: true,
      source_registration_available: false,
    }));
    if (url.endsWith("/me")) return Promise.resolve(response({
      user_id: userId, organization_id: organizationId, organization_name: "Synthetic workspace", role,
    }));
    if (url.endsWith("/current")) return Promise.resolve(response({
      id: organizationId, name: "Synthetic workspace", created_at: "2026-01-01T00:00:00Z",
    }));
    if (url.endsWith("/api-keys") && !denied) return Promise.resolve(response({ items: [] }));
    if (denied) return Promise.resolve(response(null, 403));
    if (url.endsWith("/members/preview")) return Promise.resolve(response({
      items: [{ id: memberId, user_id: userId, role: "ADMIN", enabled: true, revision: 1 }], has_more: false,
    }));
    if (url.endsWith("/audit/recent")) return Promise.resolve(response({
      items: [{
        id: "10000000-0000-4000-8000-000000000004", actor_membership_id: memberId,
        action: "auth.register", outcome: "allowed", resource_id: null, created_at: "2026-01-01T00:00:00Z",
      }], has_more: true,
    }));
    throw new Error("Unexpected request");
  });
  vi.stubGlobal("fetch", fetch);
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={client}><MemoryRouter><Organization /></MemoryRouter></QueryClientProvider>);
  return fetch;
}
afterEach(() => vi.unstubAllGlobals());

it("renders server-provided member/audit previews and preserves the incomplete-history warning", async () => {
  mount("ADMIN");
  expect(await screen.findByRole("heading", { name: "Synthetic workspace" }, { timeout: 5000 })).toBeVisible();
  expect(await screen.findByRole("cell", { name: "auth.register" })).toBeVisible();
  expect(screen.getByRole("cell", { name: userId })).toBeVisible();
  expect(screen.getByText(/Older events exist beyond this preview/)).toBeVisible();
});

it("does not request admin-only previews for a viewer", async () => {
  const fetch = mount("VIEWER");
  expect(await screen.findByRole("heading", { name: "Administrator access required" })).toBeVisible();
  expect(fetch.mock.calls.some(([url]) => url.includes("/members/") || url.includes("/audit/"))).toBe(false);
  expect(screen.queryByRole("table")).not.toBeInTheDocument();
});

it("does not replace a server permission denial with empty successful data", async () => {
  mount("ADMIN", true);
  expect(await screen.findAllByText(/current permissions/)).not.toHaveLength(0);
  expect(screen.queryByRole("table")).not.toBeInTheDocument();
});

it("sends a CSRF-protected revision and explicitly displays a last-admin conflict", async () => {
  const fetch = mount("ADMIN", false, 409);
  const user = userEvent.setup();
  await user.selectOptions(await screen.findByRole("combobox", { name: "Role" }), "VIEWER");
  await user.click(screen.getByRole("button", { name: "Save access" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("last active administrator");
  const change = fetch.mock.calls.find(([, options]) => options?.method === "PATCH");
  expect(change?.[1]).toMatchObject({
    headers: { "X-CSRF-Token": "x".repeat(43) },
    body: JSON.stringify({ role: "VIEWER", enabled: true, expected_revision: 1 }),
  });
  expect(screen.queryByText("Membership access saved.")).not.toBeInTheDocument();
});

it("rechecks identity and removes admin controls after a successful self-demotion", async () => {
  mount("ADMIN");
  const user = userEvent.setup();
  await user.selectOptions(await screen.findByRole("combobox", { name: "Role" }), "VIEWER");
  await user.click(screen.getByRole("button", { name: "Save access" }));
  expect(await screen.findByRole("heading", { name: "Administrator access required" })).toBeVisible();
  expect(screen.queryByRole("table")).not.toBeInTheDocument();
});
