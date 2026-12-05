import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { afterEach, expect, it, vi } from "vitest";
import { Catalog } from "../src/components/Catalog";

const sourceId = "10000000-0000-4000-8000-000000000003";
const meta = { request_id: "35042fe2-e649-4d19-8aba-e902312bc755", next_cursor: null };
const catalog = {
  relations: [{
    name: { schema: "commerce", table: "orders" },
    columns: [{ name: "id", type_name: "<script>untrusted metadata</script>", nullable: false }],
    primary_key: ["id"],
  }],
  references: [],
};
function response(data: unknown, status = 200) {
  return new Response(JSON.stringify({ data, meta }), { status });
}
function mount(enabled = true, status = 200, data: unknown = catalog) {
  const fetch = vi.fn().mockImplementation((url: string) => {
    if (url.endsWith("/platform")) return Promise.resolve(response({
      name: "QueryPilot", version: "0.1.0", milestone: "foundation", analytics_available: false,
      authentication_available: true, source_registration_available: false,
      catalog_metadata_available: enabled,
    }));
    if (url.endsWith("/me")) return Promise.resolve(response({
      user_id: "10000000-0000-4000-8000-000000000001",
      organization_id: "10000000-0000-4000-8000-000000000002",
      organization_name: "Synthetic workspace", role: "VIEWER",
    }));
    return Promise.resolve(response(data, status));
  });
  vi.stubGlobal("fetch", fetch);
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={client}><MemoryRouter><Catalog /></MemoryRouter></QueryClientProvider>);
  return { fetch, client };
}
afterEach(() => vi.unstubAllGlobals());

it("keeps disabled catalogs from requesting identity or metadata", async () => {
  const { fetch } = mount(false);
  expect(await screen.findByRole("heading", { name: "Catalog metadata delivery is disabled" })).toBeVisible();
  expect(fetch.mock.calls).toHaveLength(1);
  expect(screen.queryByLabelText("Catalog source UUID")).not.toBeInTheDocument();
});

it("shows grant-filtered viewer metadata as text without caching or requesting rows", async () => {
  const { fetch, client } = mount();
  const user = userEvent.setup();
  await user.type(await screen.findByLabelText("Catalog source UUID"), sourceId);
  await user.click(screen.getByRole("button", { name: "Read catalog" }));
  expect(await screen.findByRole("heading", { name: "commerce.orders" })).toBeVisible();
  expect(screen.getByText(/<script>untrusted metadata<\/script>/)).toBeVisible();
  expect(document.querySelector("script")).toBeNull();
  expect(JSON.stringify(client.getQueryCache().getAll().map((query) => query.state))).not.toContain("untrusted metadata");
  expect(client.getMutationCache().getAll()).toHaveLength(0);
  expect(fetch.mock.calls.at(-1)).toEqual([
    `/api/v1/data-sources/${sourceId}/catalog`,
    expect.objectContaining({ cache: "no-store", credentials: "same-origin" }),
  ]);
  await user.clear(screen.getByLabelText("Catalog source UUID"));
  expect(screen.queryByRole("heading", { name: "commerce.orders" })).not.toBeInTheDocument();
});

it.each([403, 503])("surfaces status %s without retry or invented metadata", async (status) => {
  const { fetch } = mount(true, status);
  const user = userEvent.setup();
  await user.type(await screen.findByLabelText("Catalog source UUID"), sourceId);
  await user.click(screen.getByRole("button", { name: "Read catalog" }));
  expect(await screen.findByRole("alert")).toHaveTextContent(
    status === 403 ? "explicit column policy" : "unavailable",
  );
  expect(fetch.mock.calls.filter(([url]) => url.endsWith("/catalog"))).toHaveLength(1);
  expect(screen.queryByRole("heading", { name: "commerce.orders" })).not.toBeInTheDocument();
});

it("rejects invalid source IDs before dispatch and corrupt metadata after dispatch", async () => {
  const { fetch } = mount(true, 200, { ...catalog, relations: [] });
  const user = userEvent.setup();
  await user.click(await screen.findByRole("button", { name: "Read catalog" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("valid source UUID");
  expect(fetch.mock.calls.filter(([url]) => url.endsWith("/catalog"))).toHaveLength(0);
  await user.type(screen.getByLabelText("Catalog source UUID"), sourceId);
  await user.click(screen.getByRole("button", { name: "Read catalog" }));
  await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent("validate its response"));
  expect(screen.queryByRole("heading", { name: "commerce.orders" })).not.toBeInTheDocument();
});
