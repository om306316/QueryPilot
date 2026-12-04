import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it, vi } from "vitest";
import { SourceGrants } from "../src/components/SourceGrants";
import type { SourceGrant, SourceMetadata } from "../src/services/sources";

const source: SourceMetadata = {
  id: "10000000-0000-4000-8000-000000000001", name: "Synthetic source",
  credential_version_id: "10000000-0000-4000-8000-000000000002",
  dialect: "postgresql", revision: 2, connection_state: "unverified",
  created_at: "2026-01-01T00:00:00Z", revoked_at: null,
};
const memberId = "10000000-0000-4000-8000-000000000003";
const grantId = "10000000-0000-4000-8000-000000000004";
const meta = { request_id: "10000000-0000-4000-8000-000000000005", next_cursor: null };
function response(data: unknown, status = 200) {
  return status === 204 ? new Response(null, { status }) : new Response(JSON.stringify({ data, meta }), { status });
}
function mount(stored: SourceGrant[] = [], failureStatus = 0, previewHasMore = false) {
  let grants = [...stored];
  const fetch = vi.fn().mockImplementation((url: string, options?: RequestInit) => {
    if (url.endsWith("/csrf")) return Promise.resolve(response({ csrf_token: "x".repeat(43) }));
    if (url.endsWith("/members/preview")) return Promise.resolve(response({
      has_more: previewHasMore, items: [{
        id: memberId, user_id: "10000000-0000-4000-8000-000000000006",
        role: "ADMIN", enabled: true, revision: 3,
      }],
    }));
    if (options?.method === "POST") {
      if (failureStatus) return Promise.resolve(response(null, failureStatus));
      const payload = JSON.parse(String(options.body));
      const grant: SourceGrant = {
        id: grantId, source_id: source.id, membership_id: payload.membership_id,
        scope: payload.scope, enabled: payload.enabled, revision: payload.expected_revision + 1,
        membership_revision: payload.expected_membership_revision, source_revision: payload.expected_source_revision,
      };
      grants = [grant];
      return Promise.resolve(response(grant));
    }
    return Promise.resolve(response({ items: grants }));
  });
  vi.stubGlobal("fetch", fetch);
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={client}><SourceGrants source={source} queryScope={["tenant", "user", "org"]} /></QueryClientProvider>);
  return { fetch, client };
}
afterEach(() => vi.unstubAllGlobals());

async function selectMember() {
  const user = userEvent.setup();
  await user.selectOptions(await screen.findByLabelText("Source member"), memberId);
  return user;
}

it("creates eligibility with observed source/member revisions and never presents it as executable approval", async () => {
  const { fetch } = mount([], 0, true);
  const user = await selectMember();
  expect(screen.getByText("Only a member preview is listed, not all organization members.")).toBeVisible();
  await user.click(screen.getByRole("button", { name: "Save source eligibility" }));
  expect(await screen.findByText("Eligibility metadata saved. No source connection or query was executed.")).toBeVisible();
  const saved = fetch.mock.calls.find(([, options]) => options?.method === "POST");
  expect(saved?.[1]).toMatchObject({
    headers: { "X-CSRF-Token": "x".repeat(43) },
    body: JSON.stringify({
      membership_id: memberId, scope: "catalog.read", enabled: true,
      expected_revision: 0, expected_membership_revision: 3, expected_source_revision: 2,
    }),
  });
  expect(await screen.findByText(/Stored enabled - effective access rechecked by server/)).toBeVisible();
});

it("marks stale metadata and revokes using the actual grant revision, not an invented zero", async () => {
  const { fetch } = mount([{
    id: grantId, source_id: source.id, membership_id: memberId, scope: "catalog.read",
    enabled: true, revision: 5, membership_revision: 2, source_revision: 1,
  }]);
  const user = await selectMember();
  expect(screen.getByText(/Stale - reapproval required/)).toBeVisible();
  await user.click(screen.getByLabelText("Stored enabled setting"));
  await user.click(screen.getByRole("button", { name: "Save source eligibility" }));
  expect(await screen.findByText(/Stored disabled/)).toBeVisible();
  expect(JSON.parse(String(fetch.mock.calls.find(([, options]) => options?.method === "POST")?.[1]?.body)))
    .toMatchObject({ enabled: false, expected_revision: 5, expected_membership_revision: 3, expected_source_revision: 2 });
});

it.each([409, 503, 204])("preserves failure or invalid success response %s without retrying or claiming a grant", async (status) => {
  const { fetch } = mount([], status);
  const user = await selectMember();
  await user.click(screen.getByRole("button", { name: "Save source eligibility" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("no change is retried automatically");
  expect(screen.queryByText("Eligibility metadata saved. No source connection or query was executed.")).not.toBeInTheDocument();
  await waitFor(() => expect(fetch.mock.calls.filter(([, options]) => options?.method === "POST")).toHaveLength(1));
});

it("preserves a disabled grant's setting when selecting its member", async () => {
  const { fetch } = mount([{
    id: grantId, source_id: source.id, membership_id: memberId, scope: "catalog.read",
    enabled: false, revision: 5, membership_revision: 3, source_revision: 2,
  }]);
  const user = await selectMember();
  expect(screen.getByLabelText("Stored enabled setting")).not.toBeChecked();
  await user.click(screen.getByRole("button", { name: "Save source eligibility" }));
  expect(await screen.findByText("Eligibility metadata saved. No source connection or query was executed.")).toBeVisible();
  expect(JSON.parse(String(fetch.mock.calls.find(([, options]) => options?.method === "POST")?.[1]?.body)))
    .toMatchObject({ enabled: false, expected_revision: 5 });
});
