import { expect, request, test } from "@playwright/test";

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
});
