import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { afterEach, expect, it, vi } from "vitest";
import { Questions } from "../src/components/Questions";

const meta = { request_id: "35042fe2-e649-4d19-8aba-e902312bc755", next_cursor: null };
function response(data: unknown, status = 200) {
  return new Response(JSON.stringify({ data, meta }), { status });
}
function mount(enabled = true, status = 201, state = "stored_only") {
  const fetch = vi.fn().mockImplementation((url: string) => {
    if (url.endsWith("/platform")) return Promise.resolve(response({
      name: "QueryPilot", version: "0.1.0", milestone: "foundation", analytics_available: false,
      authentication_available: true, source_registration_available: false,
      catalog_metadata_available: false, question_submission_available: enabled,
    }));
    if (url.endsWith("/me")) return Promise.resolve(response({
      user_id: "10000000-0000-4000-8000-000000000001",
      organization_id: "10000000-0000-4000-8000-000000000002",
      organization_name: "Synthetic workspace", role: "VIEWER",
    }));
    if (url.endsWith("/csrf")) return Promise.resolve(response({ csrf_token: "x".repeat(43) }));
    return Promise.resolve(response({
      id: "10000000-0000-4000-8000-000000000003", created_at: "2026-01-01T00:00:00Z", state,
    }, status));
  });
  vi.stubGlobal("fetch", fetch);
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={client}><MemoryRouter><Questions /></MemoryRouter></QueryClientProvider>);
  return { fetch, client };
}
afterEach(() => vi.unstubAllGlobals());

it("does not request identity or render question inputs when disabled", async () => {
  const { fetch } = mount(false);
  expect(await screen.findByRole("heading", { name: "Protected question submission is disabled" })).toBeVisible();
  expect(fetch.mock.calls).toHaveLength(1);
  expect(screen.queryByLabelText("Protected question")).not.toBeInTheDocument();
});

it("clears submitted text and keeps it out of receipts and all caches", async () => {
  const { fetch, client } = mount();
  const user = userEvent.setup();
  await user.type(await screen.findByLabelText("Protected question"), "synthetic private text");
  await user.click(screen.getByRole("button", { name: "Store encrypted input" }));
  expect(await screen.findByRole("status")).toHaveTextContent("Input stored only");
  expect(screen.getByLabelText("Protected question")).toHaveValue("");
  expect(screen.queryByText("synthetic private text")).not.toBeInTheDocument();
  expect(JSON.stringify(client.getQueryCache().getAll().map((query) => query.state))).not.toContain("synthetic private text");
  expect(client.getMutationCache().getAll()).toHaveLength(0);
  expect(fetch.mock.calls.at(-1)?.[1]).toMatchObject({
    method: "POST", body: JSON.stringify({ question: "synthetic private text" }),
    headers: { "Content-Type": "application/json", "X-CSRF-Token": "x".repeat(43) },
  });
});

it.each([409, 503])("keeps uncertain failure %s explicit and never automatically repeats a submission", async (status) => {
  const { fetch } = mount(true, status);
  const user = userEvent.setup();
  await user.type(await screen.findByLabelText("Protected question"), "synthetic private text");
  await user.click(screen.getByRole("button", { name: "Store encrypted input" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("Not retried automatically");
  expect(screen.getByLabelText("Protected question")).toHaveValue("");
  expect(fetch.mock.calls.filter(([url]) => url === "/api/v1/questions")).toHaveLength(1);
  expect(screen.queryByText(/Input stored only/)).not.toBeInTheDocument();
});

it("rejects an analytical-success shaped receipt rather than claiming storage", async () => {
  mount(true, 201, "completed");
  const user = userEvent.setup();
  await user.type(await screen.findByLabelText("Protected question"), "synthetic private text");
  await user.click(screen.getByRole("button", { name: "Store encrypted input" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("validate its receipt");
  expect(screen.queryByText(/Input stored only/)).not.toBeInTheDocument();
});
