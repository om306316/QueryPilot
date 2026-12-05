import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { afterEach, expect, it, vi } from "vitest";
import { Metrics } from "../src/components/Metrics";

const source = "10000000-0000-4000-8000-000000000001";
const meta = { request_id: source, next_cursor: null };
function response(data: unknown, status = 200) { return new Response(JSON.stringify({ data, meta }), { status }); }
function mount(enabled = true, status = 200, mismatch = false) {
  const fetch = vi.fn().mockImplementation((url: string) => {
    if (url.endsWith("/platform")) return Promise.resolve(response({
      name: "QueryPilot", version: "0.1.0", milestone: "foundation", analytics_available: false,
      authentication_available: true, source_registration_available: false,
      semantic_catalog_available: enabled,
    }));
    if (url.endsWith("/me")) return Promise.resolve(response({
      user_id: source, organization_id: source, organization_name: "Synthetic workspace", role: "VIEWER",
    }));
    return Promise.resolve(response({
      version: { id: source, source_id: source, catalog_version_id: source,
        key: mismatch ? "different" : "captured_revenue", revision: 1, created_at: "2026-01-01T00:00:00Z" },
      approval_id: source, definition: {
        format_version: 1, key: "captured_revenue", description: "<img src=x onerror=alert(1)>",
        relation: { schema: "ledger", table: "entries" }, grain: ["id"], date_column: "event_time",
        formula: { operator: "sum", column: "amount", currency_column: "currency", currency: "USD" },
        dimensions: [], filters: [],
      },
    }, status));
  });
  vi.stubGlobal("fetch", fetch);
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={client}><MemoryRouter><Metrics /></MemoryRouter></QueryClientProvider>);
  return { fetch, client };
}
afterEach(() => vi.unstubAllGlobals());
async function read() {
  const user = userEvent.setup();
  await user.type(await screen.findByLabelText("Metric source UUID"), source);
  await user.type(screen.getByLabelText("Metric key"), "captured_revenue");
  await user.click(screen.getByRole("button", { name: "Read approved metric" }));
}

it("keeps disabled metric delivery from requesting identity or definitions", async () => {
  const { fetch } = mount(false);
  expect(await screen.findByRole("heading", { name: "Semantic metric delivery is disabled" })).toBeVisible();
  expect(fetch.mock.calls).toHaveLength(1);
});

it("renders approved meaning as text, never caches it, and clears changed selections", async () => {
  const { client } = mount();
  await read();
  expect(await screen.findByRole("heading", { name: "captured_revenue" })).toBeVisible();
  expect(screen.getByText("<img src=x onerror=alert(1)>")).toBeVisible();
  expect(screen.queryByRole("img")).not.toBeInTheDocument();
  expect(JSON.stringify(client.getQueryCache().getAll().map((query) => query.state))).not.toContain("captured_revenue");
  expect(client.getMutationCache().getAll()).toHaveLength(0);
  await userEvent.setup().clear(screen.getByLabelText("Metric source UUID"));
  expect(screen.queryByRole("heading", { name: "captured_revenue" })).not.toBeInTheDocument();
});

it.each([403, 503])("surfaces unavailable metric %s without retry or invented meaning", async (status) => {
  const { fetch } = mount(true, status);
  await read();
  expect(await screen.findByRole("alert")).toBeVisible();
  expect(screen.queryByRole("heading", { name: "captured_revenue" })).not.toBeInTheDocument();
  expect(fetch.mock.calls.filter(([url]) => url.includes("/metrics/"))).toHaveLength(1);
});

it("rejects a response bound to another metric key", async () => {
  mount(true, 200, true);
  await read();
  expect(await screen.findByRole("alert")).toHaveTextContent("validate its definition");
  expect(screen.queryByRole("heading", { name: "captured_revenue" })).not.toBeInTheDocument();
});
