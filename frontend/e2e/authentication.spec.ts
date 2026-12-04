import { expect, test } from "@playwright/test";

test("real organization registration, cookie session, refresh, logout and login", async ({ page, context }) => {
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
  await expect(page.getByRole("button", { name: "Sign out" })).toBeEnabled();
  await page.getByRole("button", { name: "Sign out" }).click();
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
});
