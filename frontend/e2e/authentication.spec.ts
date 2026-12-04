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
  const cookies = await context.cookies();
  const sessionCookies = cookies.filter((cookie) => /qp_(access|refresh)$/.test(cookie.name));
  expect(sessionCookies.length).toBe(2);
  expect(sessionCookies.every((cookie) => cookie.httpOnly && cookie.sameSite === "Strict")).toBe(true);
  expect(await page.evaluate(() => Object.keys(localStorage).some((key) => /token|password|session/i.test(key)))).toBe(false);
  expect(await page.evaluate(() => sessionStorage.length)).toBe(0);
  const refreshed = page.waitForResponse((response) => response.url().endsWith("/auth/refresh"));
  await page.getByRole("button", { name: "Renew session" }).click();
  expect((await refreshed).status()).toBe(200);
  await expect(page.getByRole("button", { name: "Sign out" })).toBeEnabled();
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByRole("heading", { name: "Sign in to your workspace" })).toBeVisible();
  expect((await context.cookies()).some((cookie) => /qp_(access|refresh)$/.test(cookie.name))).toBe(false);
  await page.getByLabel("Email", { exact: true }).fill(email);
  await page.getByLabel("Password", { exact: true }).fill(password);
  await page.getByLabel("Organization UUID").fill(organizationId);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Signed in to Browser-tested synthetic organization" })).toBeVisible();
});
