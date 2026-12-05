import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import App from "../src/App";

const meta = { request_id: "35042fe2-e649-4d19-8aba-e902312bc755", next_cursor: null };
function mount() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(<QueryClientProvider client={client}><MemoryRouter initialEntries={["/engineering"]}><App /></MemoryRouter></QueryClientProvider>);
}

afterEach(() => vi.unstubAllGlobals());

describe("foundation overview", () => {
  it("uses real service responses and rechecks on request", async () => {
    const fetch = vi.fn().mockImplementation((url: string) => Promise.resolve(new Response(
      JSON.stringify(url.includes("platform") ? {
        data: { name: "QueryPilot", version: "0.1.0", milestone: "foundation", analytics_available: false, authentication_available: false, source_registration_available: false }, meta,
      } : { data: { status: "ready" }, meta }),
      { status: 200, headers: { "Content-Type": "application/json" } },
    )));
    vi.stubGlobal("fetch", fetch);
    mount();
    expect(await screen.findByRole("heading", { name: "Connected" })).toBeVisible();
    expect(await screen.findByRole("heading", { name: "Ready" })).toBeVisible();
    expect(screen.getByText("Source execution disabled")).toBeVisible();
    await userEvent.click(screen.getByRole("button", { name: "Check services" }));
    await waitFor(() => expect(fetch).toHaveBeenCalledTimes(4));
  });

  it("does not present dependency failure as ready", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(
      JSON.stringify({ data: { status: "not_ready" }, meta }), { status: 503 },
    )));
    mount();
    expect(await screen.findByRole("heading", { name: "Not ready" })).toBeVisible();
    expect(await screen.findByRole("heading", { name: "Unavailable" })).toBeVisible();
    expect(screen.queryByRole("heading", { name: "Ready" })).not.toBeInTheDocument();
  });

  it("shows failed transport as unknown and supports a theme change", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("network unavailable")));
    mount();
    expect(await screen.findByRole("heading", { name: "Unknown" })).toBeVisible();
    const previous = document.documentElement.dataset.theme;
    await userEvent.click(screen.getByRole("button", { name: /Switch to .* theme/ }));
    expect(document.documentElement.dataset.theme).not.toBe(previous);
  });
});
