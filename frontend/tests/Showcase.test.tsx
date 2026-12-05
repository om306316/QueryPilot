import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import App from "../src/App";
import { evidenceReport, resultCsv, type DemoAnalysis } from "../src/services/showcase";

const meta = { request_id: "35042fe2-e649-4d19-8aba-e902312bc755", next_cursor: null };
const catalog = {
  mode: "synthetic_showcase", name: "Synthetic commerce", dialect: "sqlite",
  planner: "Curated deterministic planner", reference_clock: "2026-04-01T00:00:00+00:00",
  dataset_sha256: "a".repeat(64), tables: { payments: ["payment_date", "amount_cents"] },
  row_counts: { payments: 2172 }, prompts: ["Why did captured revenue decline last month?"],
  captured_revenue_cents: 850000, net_revenue_cents: 838000, customers: 300,
};
const answered: DemoAnalysis = {
  mode: "synthetic_showcase", planner: "curated deterministic planner",
  question: catalog.prompts[0], status: "answered", metric: "captured",
  answer: "Captured revenue declined 15.00%. Latin America accounts for the decrease.",
  queries: [{
    label: "Monthly recognized payments",
    sql: "SELECT month, value_cents FROM commerce.payments",
    parameters: { start: "2026-02-01" }, columns: ["month", "value_cents"],
    rows: [{ month: "2026-02", value_cents: 1000000 }, { month: "2026-03", value_cents: 850000 }],
  }],
  chart: { kind: "bar", x: "month", y: "value_cents", unit: "USD cents" },
  caveats: ["Synthetic data only; no LLM is connected."], elapsed_ms: 12.5,
  dataset_sha256: "a".repeat(64), reference_clock: catalog.reference_clock,
};
function mount() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={client}><MemoryRouter><App /></MemoryRouter></QueryClientProvider>);
}
function respond(data: unknown) {
  return new Response(JSON.stringify({ data, meta }), { status: 200 });
}
afterEach(() => vi.unstubAllGlobals());

describe("synthetic analyst showcase", () => {
  it("connects a question to typed SQL results, chart, evidence and recent questions", async () => {
    const fetch = vi.fn().mockImplementation((url: string) => Promise.resolve(
      respond(url.endsWith("/catalog") ? catalog : answered),
    ));
    vi.stubGlobal("fetch", fetch);
    vi.stubGlobal("ResizeObserver", class { observe() {} unobserve() {} disconnect() {} });
    mount();
    await userEvent.click(await screen.findByRole("button", { name: "Analyze question" }));
    expect(await screen.findByText(answered.answer)).toBeVisible();
    expect(screen.getByLabelText("Executed result chart")).toBeInTheDocument();
    expect(screen.getByRole("cell", { name: "$10,000.00" })).toBeVisible();
    await userEvent.click(screen.getByText(/SQL and bound parameters/));
    expect(screen.getByText(answered.queries[0].sql)).toBeVisible();
    expect(screen.getByRole("button", { name: "Export report" })).toBeVisible();
    expect(screen.getByRole("heading", { name: "Recent questions" })).toBeVisible();
    expect(fetch).toHaveBeenCalledWith("/api/v1/demo/analyze", expect.objectContaining({
      method: "POST", body: JSON.stringify({ question: catalog.prompts[0], metric: "captured" }),
    }));
  });

  it("shows clarification instead of fabricated charts or export", async () => {
    vi.stubGlobal("fetch", vi.fn().mockImplementation((url: string) => Promise.resolve(respond(
      url.endsWith("/catalog") ? catalog : {
        ...answered, status: "needs_clarification", answer: "Choose a supported question.",
        question: "Forecast revenue", queries: [], chart: null,
      },
    ))));
    mount();
    const input = await screen.findByLabelText("Your business question");
    await userEvent.clear(input);
    await userEvent.type(input, "Forecast revenue");
    await userEvent.click(screen.getByRole("button", { name: "Analyze question" }));
    expect(await screen.findByText("Choose a supported question.")).toBeVisible();
    expect(screen.queryByLabelText("Executed result chart")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Export report" })).not.toBeInTheDocument();
  });

  it("does not substitute demo results when the API fails", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("network unavailable")));
    mount();
    expect(await screen.findByRole("heading", { name: "Showcase unavailable" })).toBeVisible();
    expect(screen.queryByRole("button", { name: "Analyze question" })).not.toBeInTheDocument();
  });

  it("exports the actual evidence and preserves exact cents in CSV", () => {
    expect(resultCsv(answered.queries[0])).toContain('"2026-03","850000"');
    const report = evidenceReport(answered);
    expect(report).toContain(answered.answer);
    expect(report).toContain(answered.queries[0].sql);
    expect(report).toContain('"start":"2026-02-01"');
    expect(report).toContain(answered.dataset_sha256);
    expect(report).toContain("Synthetic data only");
  });
});
