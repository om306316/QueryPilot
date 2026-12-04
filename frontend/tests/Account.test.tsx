import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { afterEach, expect, it, vi } from "vitest";
import { Account } from "../src/components/Account";
import { refreshSession } from "../src/services/auth";

const meta = { request_id: "35042fe2-e649-4d19-8aba-e902312bc755", next_cursor: null };
const identity = {
  user_id: "10000000-0000-4000-8000-000000000001",
  organization_id: "10000000-0000-4000-8000-000000000002",
  role: "ADMIN",
  organization_name: "Synthetic workspace",
};
function response(data: unknown, status = 200) {
  return new Response(JSON.stringify({ data, meta }), { status });
}
function platform(enabled: boolean) {
  return response({ name: "QueryPilot", version: "0.1.0", milestone: "foundation",
    analytics_available: false, authentication_available: enabled, source_registration_available: false });
}
function mount() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={client}><MemoryRouter><Account /></MemoryRouter></QueryClientProvider>);
  return client;
}
afterEach(() => vi.unstubAllGlobals());

it("does not render a login form when the server has disabled authentication", async () => {
  const fetch = vi.fn().mockImplementation(() => Promise.resolve(platform(false)));
  vi.stubGlobal("fetch", fetch);
  mount();
  expect(await screen.findByText("Authentication is disabled")).toBeVisible();
  expect(screen.queryByLabelText("Password")).not.toBeInTheDocument();
  expect(fetch).toHaveBeenCalledTimes(1);
});

it("registers using CSRF and shows the actual organization, then signs out", async () => {
  const fetch = vi.fn().mockImplementation((url: string) => {
    if (url.endsWith("/platform")) return Promise.resolve(platform(true));
    if (url.endsWith("/me")) return Promise.resolve(response(null, 401));
    if (url.endsWith("/csrf")) return Promise.resolve(response({ csrf_token: "c".repeat(43) }));
    if (url.endsWith("/register")) return Promise.resolve(response(identity, 201));
    if (url.endsWith("/logout")) return Promise.resolve(new Response(null, { status: 204 }));
    throw new Error("Unexpected request");
  });
  vi.stubGlobal("fetch", fetch);
  const client = mount();
  await userEvent.click(await screen.findByRole("button", { name: "Create a development account" }));
  await userEvent.type(screen.getByLabelText("Email"), "synthetic@example.com");
  await userEvent.type(screen.getByLabelText("Password"), "a sufficiently long password");
  await userEvent.type(screen.getByLabelText("Organization name"), "Synthetic workspace");
  await userEvent.click(screen.getByRole("button", { name: "Create development account" }));
  expect(await screen.findByRole("heading", { name: "Signed in to Synthetic workspace" })).toBeVisible();
  const request = fetch.mock.calls.find(([url]) => url.endsWith("/register"));
  expect(request?.[1].credentials).toBe("same-origin");
  expect(request?.[1].headers["X-CSRF-Token"]).toBe("c".repeat(43));
  expect(screen.getByText(identity.organization_id)).toBeVisible();
  client.setQueryData(["tenant", identity.user_id, identity.organization_id, "private"], "synthetic private data");
  await userEvent.click(screen.getByRole("button", { name: "Sign out" }));
  expect(await screen.findByRole("heading", { name: "Sign in to your workspace" })).toBeVisible();
  expect(screen.queryByText(identity.organization_id)).not.toBeInTheDocument();
  expect(client.getQueriesData({ queryKey: ["tenant"] })).toEqual([]);
});

it("keeps denied credentials signed out and displays the safe failure", async () => {
  vi.stubGlobal("fetch", vi.fn().mockImplementation((url: string) => Promise.resolve(
    url.endsWith("/platform") ? platform(true)
      : url.endsWith("/csrf") ? response({ csrf_token: "c".repeat(43) }) : response(null, 401),
  )));
  mount();
  await screen.findByRole("button", { name: "Sign in" });
  await userEvent.type(screen.getByLabelText("Email"), "synthetic@example.com");
  await userEvent.type(screen.getByLabelText("Password"), "incorrect password");
  await userEvent.type(screen.getByLabelText("Organization UUID"), identity.organization_id);
  await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("Sign-in failed");
  expect(screen.queryByRole("button", { name: "Sign out" })).not.toBeInTheDocument();
});

it("serializes concurrent refresh calls instead of replaying the refresh cookie", async () => {
  const fetch = vi.fn().mockImplementation((url: string) => Promise.resolve(
    url.endsWith("/csrf") ? response({ csrf_token: "c".repeat(43) }) : response(identity),
  ));
  vi.stubGlobal("fetch", fetch);
  const [first, second] = await Promise.all([refreshSession(), refreshSession()]);
  expect(first).toEqual(identity);
  expect(second).toEqual(identity);
  await waitFor(() => expect(fetch).toHaveBeenCalledTimes(2));
});

it("signs out all devices through the protected endpoint and removes tenant caches", async () => {
  const fetch = vi.fn().mockImplementation((url: string) => {
    if (url.endsWith("/platform")) return Promise.resolve(platform(true));
    if (url.endsWith("/csrf")) return Promise.resolve(response({ csrf_token: "c".repeat(43) }));
    if (url.endsWith("/logout-all")) return Promise.resolve(new Response(null, { status: 204 }));
    if (url.endsWith("/me")) return Promise.resolve(response(identity));
    throw new Error("Unexpected request");
  });
  vi.stubGlobal("fetch", fetch);
  const client = mount();
  client.setQueryData(["tenant", identity.user_id, identity.organization_id, "private"], "private");
  await userEvent.click(await screen.findByRole("button", { name: "Sign out all devices" }));
  expect(await screen.findByRole("heading", { name: "Sign in to your workspace" })).toBeVisible();
  const request = fetch.mock.calls.find(([url]) => url.endsWith("/logout-all"));
  expect(request?.[1].method).toBe("POST");
  expect(request?.[1].headers["X-CSRF-Token"]).toBe("c".repeat(43));
  expect(client.getQueriesData({ queryKey: ["tenant"] })).toEqual([]);
});

it.each([204, 401])("handles password-change response %i without inventing success", async (status) => {
  const fetch = vi.fn().mockImplementation((url: string) => {
    if (url.endsWith("/platform")) return Promise.resolve(platform(true));
    if (url.endsWith("/csrf")) return Promise.resolve(response({ csrf_token: "c".repeat(43) }));
    if (url.endsWith("/password")) return Promise.resolve(status === 204
      ? new Response(null, { status }) : response(null, status));
    if (url.endsWith("/me")) return Promise.resolve(response(identity));
    throw new Error("Unexpected request");
  });
  vi.stubGlobal("fetch", fetch);
  const client = mount();
  client.setQueryData(["tenant", identity.user_id, identity.organization_id, "private"], "private");
  const user = userEvent.setup();
  await user.type(await screen.findByLabelText("Current password"), "an original synthetic password");
  await user.type(screen.getByLabelText("New password"), "a replacement synthetic password");
  await user.click(screen.getByRole("button", { name: "Change password and sign out" }));
  if (status === 204) {
    expect(await screen.findByRole("heading", { name: "Sign in to your workspace" })).toBeVisible();
    expect(client.getQueriesData({ queryKey: ["tenant"] })).toEqual([]);
  } else {
    expect(await screen.findByRole("alert")).toHaveTextContent("Current password was rejected");
    expect(screen.getByRole("heading", { name: "Signed in to Synthetic workspace" })).toBeVisible();
  }
  const request = fetch.mock.calls.find(([url]) => url.endsWith("/password"));
  expect(request?.[1].headers["X-CSRF-Token"]).toBe("c".repeat(43));
  expect(request?.[1].body).toBe(JSON.stringify({
    current_password: "an original synthetic password", new_password: "a replacement synthetic password",
  }));
});
