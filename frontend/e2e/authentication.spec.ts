import { expect, request, test } from "@playwright/test";

test("catalog delivery stays disabled in the default Compose runtime", async ({ page }) => {
  const catalogRequests: string[] = [];
  page.on("request", (entry) => {
    if (/\/api\/v1\/data-sources\/.*\/catalog/.test(entry.url())) catalogRequests.push(entry.url());
  });
  await page.goto("/catalog");
  await expect(page.getByRole("heading", { name: "Catalog metadata delivery is disabled" })).toBeVisible();
  await expect(page.getByLabel("Catalog source UUID")).toHaveCount(0);
  expect(catalogRequests).toEqual([]);
  await page.goto("/questions");
  await expect(page.getByRole("heading", { name: "Protected question submission is disabled" })).toBeVisible();
  await expect(page.getByLabel("Protected question")).toHaveCount(0);
  await page.goto("/metrics");
  await expect(page.getByRole("heading", { name: "Semantic metric delivery is disabled" })).toBeVisible();
  await expect(page.getByLabel("Metric source UUID")).toHaveCount(0);
});

test("real organization registration, cookie session, refresh, logout and login", async ({ page, context, baseURL }) => {
  test.setTimeout(120_000);
  const email = `synthetic-${crypto.randomUUID()}@example.com`;
  const password = "a synthetic browser test password";
  await page.goto("/account");
  await page.getByRole("button", { name: "Create a development account" }).click();
  await page.getByLabel("Email", { exact: true }).fill(email);
  await page.getByLabel("Password", { exact: true }).fill(password);
  await page.getByLabel("Organization name").fill("Browser-tested synthetic organization");
  const registration = page.waitForResponse((response) =>
    response.url().endsWith("/auth/register") && response.request().method() === "POST");
  await page.getByRole("button", { name: "Create development account" }).click();
  const registered = await registration;
  expect(registered.status()).toBe(201);
  const body: unknown = await registered.json();
  expect(JSON.stringify(body)).not.toMatch(/access_token|refresh_token|password_hash/);
  await expect(page.getByRole("heading", { name: "Signed in to Browser-tested synthetic organization" })).toBeVisible();
  const organizationId = await page.locator("dd code").first().innerText();
  await page.getByRole("link", { name: "View organization and administration" }).click();
  await expect(page.getByRole("heading", { name: "Browser-tested synthetic organization" })).toBeVisible();
  await expect(page.getByRole("cell", { name: "auth.register", exact: true })).toBeVisible();
  await page.getByRole("combobox", { name: "Role" }).selectOption("VIEWER");
  const lastAdmin = page.waitForResponse((response) =>
    response.url().includes("/organizations/current/members/") && response.request().method() === "PATCH");
  await page.getByRole("button", { name: "Save access" }).click();
  expect((await lastAdmin).status()).toBe(409);
  await expect(page.getByRole("alert")).toContainText("last active administrator");
  await page.getByRole("link", { name: "Account", exact: true }).click();
  const cookies = await context.cookies();
  const sessionCookies = cookies.filter((cookie) => /qp_(access|refresh)$/.test(cookie.name));
  expect(sessionCookies.length).toBe(2);
  expect(sessionCookies.every((cookie) => cookie.httpOnly && cookie.sameSite === "Strict")).toBe(true);
  expect(await page.evaluate(() => Object.keys(localStorage).some((key) => /token|password|session/i.test(key)))).toBe(false);
  expect(await page.evaluate(() => sessionStorage.length)).toBe(0);
  const refreshed = page.waitForResponse((response) => response.url().endsWith("/auth/refresh"));
  await page.getByRole("button", { name: "Renew session" }).click();
  expect((await refreshed).status()).toBe(200);
  await page.getByRole("link", { name: "View organization and administration" }).click();
  await expect(page.getByRole("cell", { name: "auth.refresh", exact: true })).toBeVisible();
  await page.getByRole("link", { name: "Account", exact: true }).click();
  await expect(page.getByRole("button", { name: "Sign out", exact: true })).toBeEnabled();
  await page.getByRole("button", { name: "Sign out", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Sign in to your workspace" })).toBeVisible();
  expect((await context.cookies()).some((cookie) => /qp_(access|refresh)$/.test(cookie.name))).toBe(false);
  await page.getByLabel("Email", { exact: true }).fill(email);
  await page.getByLabel("Password", { exact: true }).fill(password);
  await page.getByLabel("Organization UUID").fill(organizationId);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Signed in to Browser-tested synthetic organization" })).toBeVisible();
  const oldAccess = (await context.cookies()).find((cookie) => /qp_access$/.test(cookie.name));
  expect(oldAccess).toBeDefined();
  const revoked = page.waitForResponse((response) => response.url().endsWith("/auth/logout-all"));
  await page.getByRole("button", { name: "Sign out all devices" }).click();
  expect((await revoked).status()).toBe(204);
  await expect(page.getByRole("heading", { name: "Sign in to your workspace" })).toBeVisible();
  if (!oldAccess) throw new Error("Expected the synthetic authenticated cookie");
  const denied = await page.request.get("/api/v1/auth/me", {
    headers: { Cookie: `${oldAccess.name}=${oldAccess.value}` },
  });
  expect(denied.status()).toBe(401);
  await page.getByLabel("Email", { exact: true }).fill(email);
  await page.getByLabel("Password", { exact: true }).fill(password);
  await page.getByLabel("Organization UUID").fill(organizationId);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Signed in to Browser-tested synthetic organization" })).toBeVisible();
  const replacement = "a replacement synthetic browser password";
  await page.getByLabel("Current password", { exact: true }).fill(password);
  await page.getByLabel("New password", { exact: true }).fill(replacement);
  const changed = page.waitForResponse((response) => response.url().endsWith("/auth/password"));
  await page.getByRole("button", { name: "Change password and sign out" }).click();
  expect((await changed).status()).toBe(204);
  await expect(page.getByRole("heading", { name: "Sign in to your workspace" })).toBeVisible();
  await page.getByLabel("Email", { exact: true }).fill(email);
  await page.getByLabel("Password", { exact: true }).fill(password);
  await page.getByLabel("Organization UUID").fill(organizationId);
  const oldPassword = page.waitForResponse((response) => response.url().endsWith("/auth/login"));
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  expect((await oldPassword).status()).toBe(401);
  await expect(page.getByRole("alert")).toContainText("Sign-in failed");
  await page.getByLabel("Password", { exact: true }).fill(replacement);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Signed in to Browser-tested synthetic organization" })).toBeVisible();
  await page.getByRole("link", { name: "View organization and administration" }).click();
  await page.getByLabel("Key name").fill("Browser read key");
  async function createKey() {
    const created = page.waitForResponse((response) =>
      response.url().endsWith("/api-keys") && response.request().method() === "POST");
    await page.getByRole("button", { name: "Create read-only key" }).click();
    return created;
  }
  let created = await createKey();
  if (created.status() === 429) {
    await expect(page.getByRole("alert")).toContainText("Too many changes");
    const retryAfter = Number(created.headers()["retry-after"]);
    expect(Number.isInteger(retryAfter) && retryAfter > 0 && retryAfter <= 60).toBe(true);
    // Honor the real Redis window; the application does not retry credential mutations.
    await page.waitForTimeout((retryAfter + 1) * 1000);
    created = await createKey();
  }
  expect(created.status()).toBe(201);
  const disclosure = page.getByLabel("New API key secret");
  await expect(disclosure).toBeVisible();
  const firstSecret = await disclosure.inputValue();
  expect(/^qpk_[0-9a-f]{32}_[0-9a-f]{32}_[A-Za-z0-9_-]{43}$/.test(firstSecret)).toBe(true);
  await page.getByRole("button", { name: "Dismiss secret" }).click();
  await expect(disclosure).not.toBeVisible();
  await page.reload();
  await expect(page.getByRole("button", { name: "Rotate Browser read key" })).toBeVisible();
  await expect(disclosure).not.toBeVisible();
  const reader = await request.newContext({ baseURL });
  const read = (secret: string, suffix = "") => reader.get(`/api/v1/organizations/current${suffix}`, {
    headers: { Authorization: `Bearer ${secret}` },
  });
  try {
    expect((await read(firstSecret)).status()).toBe(200);
    expect((await read(firstSecret, "/audit/recent")).status()).toBe(403);
    const rotated = page.waitForResponse((response) => response.url().endsWith("/rotate"));
    await page.getByRole("button", { name: "Rotate Browser read key" }).click();
    expect((await rotated).status()).toBe(200);
    await expect(disclosure).toBeVisible();
    const nextSecret = await disclosure.inputValue();
    expect(nextSecret !== firstSecret).toBe(true);
    expect((await read(firstSecret)).status()).toBe(401);
    expect((await read(nextSecret)).status()).toBe(200);
    expect(await page.evaluate((value) =>
      JSON.stringify(localStorage).includes(value) || JSON.stringify(sessionStorage).includes(value), nextSecret)).toBe(false);
    const revokedKey = page.waitForResponse((response) =>
      response.url().includes("/api-keys/") && response.request().method() === "DELETE");
    await page.getByRole("button", { name: "Revoke Browser read key" }).click();
    expect((await revokedKey).status()).toBe(204);
    await expect(disclosure).not.toBeVisible();
    await expect(page.getByText("No unrevoked, unexpired keys.")).toBeVisible();
    expect((await read(nextSecret)).status()).toBe(401);
  } finally {
    await reader.dispose();
  }
  await page.getByRole("link", { name: "Sources", exact: true }).click();
  await page.getByLabel("Source name").fill("Browser synthetic source");
  await page.getByLabel("Database hostname").fill("db.example.com");
  await page.getByLabel("Database name").fill("synthetic");
  await page.getByLabel("Source username").fill("synthetic_reader");
  const sourcePassword = "synthetic browser source password";
  await page.getByLabel("Source password").fill(sourcePassword);
  const registeredSource = page.waitForResponse((response) =>
    response.url().endsWith("/data-sources") && response.request().method() === "POST");
  await page.getByRole("button", { name: "Register unverified source" }).click();
  const sourceResponse = await registeredSource;
  expect(sourceResponse.status()).toBe(201);
  expect((await sourceResponse.text()).includes(sourcePassword)).toBe(false);
  await expect(page.getByLabel("Source password")).toBeEmpty();
  const sourceCard = page.getByRole("article").filter({ has: page.getByRole("heading", { name: "Browser synthetic source" }) });
  await expect(sourceCard.getByText("Unverified - no connection tested")).toBeVisible();
  await sourceCard.getByRole("button", { name: "Manage Browser synthetic source eligibility" }).click();
  await sourceCard.getByLabel("Source member").selectOption({ index: 1 });
  const sourceGrant = page.waitForResponse((response) =>
    response.url().endsWith("/grants") && response.request().method() === "POST");
  await sourceCard.getByRole("button", { name: "Save source eligibility" }).click();
  const grantedSource = await sourceGrant;
  expect(grantedSource.status()).toBe(200);
  expect(grantedSource.request().postDataJSON()).toMatchObject({
    expected_revision: 0, expected_source_revision: 1, scope: "catalog.read", enabled: true,
  });
  await expect(sourceCard.getByText(/Stored enabled - effective access rechecked by server/)).toBeVisible();
  await sourceCard.getByRole("button", { name: "Close source eligibility" }).click();
  await sourceCard.getByRole("button", { name: "Rotate Browser synthetic source credentials" }).click();
  await sourceCard.getByLabel("Source username").fill("synthetic_replacement");
  await sourceCard.getByLabel("Source password").fill("replacement synthetic credential");
  const sourceRotation = page.waitForResponse((response) =>
    response.url().endsWith("/credentials") && response.request().method() === "POST");
  await sourceCard.getByRole("button", { name: "Replace source credentials" }).click();
  expect((await sourceRotation).status()).toBe(200);
  await expect(sourceCard.getByText(/revision 2/)).toBeVisible();
  await sourceCard.getByRole("button", { name: "Manage Browser synthetic source eligibility" }).click();
  await expect(sourceCard.getByText(/Stale - reapproval required/)).toBeVisible();
  await sourceCard.getByLabel("Source member").selectOption({ index: 1 });
  await sourceCard.getByLabel("Stored enabled setting").uncheck();
  const disabledGrant = page.waitForResponse((response) =>
    response.url().endsWith("/grants") && response.request().method() === "POST");
  await sourceCard.getByRole("button", { name: "Save source eligibility" }).click();
  const disabledSourceGrant = await disabledGrant;
  expect(disabledSourceGrant.status()).toBe(200);
  expect(disabledSourceGrant.request().postDataJSON()).toMatchObject({
    expected_revision: 1, expected_source_revision: 2, scope: "catalog.read", enabled: false,
  });
  await expect(sourceCard.getByText(/Stored disabled/)).toBeVisible();
  await sourceCard.getByRole("button", { name: "Close source eligibility" }).click();
  const sourceRevocation = page.waitForResponse((response) =>
    response.url().includes("/data-sources/") && response.request().method() === "DELETE");
  await sourceCard.getByRole("button", { name: "Revoke Browser synthetic source" }).click();
  expect((await sourceRevocation).status()).toBe(200);
  await expect(sourceCard.getByText("Revoked", { exact: true })).toBeVisible();
  expect(await page.evaluate((value) =>
    JSON.stringify(localStorage).includes(value) || JSON.stringify(sessionStorage).includes(value), sourcePassword)).toBe(false);
});
