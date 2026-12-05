import { expect, test } from "@playwright/test";

test("real authenticated catalog reads expose only explicitly selected stored columns", async ({ page }) => {
  const email = process.env.QUERYPILOT_TEST_CATALOG_EMAIL;
  const organization = process.env.QUERYPILOT_TEST_CATALOG_ORGANIZATION;
  const source = process.env.QUERYPILOT_TEST_CATALOG_SOURCE;
  test.skip(!email && !organization && !source, "Requires the explicitly provisioned disposable catalog fixture");
  if (!email || !organization || !source) throw new Error("The catalog fixture configuration is incomplete");
  await page.goto("/account");
  await page.getByLabel("Email", { exact: true }).fill(email);
  await page.getByLabel("Password", { exact: true }).fill("synthetic catalog browser acceptance password");
  await page.getByLabel("Organization UUID").fill(organization);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Signed in to Synthetic catalog browser workspace" })).toBeVisible();
  await page.getByRole("link", { name: "Catalog", exact: true }).click();
  await page.getByLabel("Catalog source UUID").fill(source);
  const read = page.waitForResponse((response) =>
    response.url().endsWith(`/data-sources/${source}/catalog`) && response.request().method() === "GET");
  await page.getByRole("button", { name: "Read catalog" }).click();
  const metadata = await read;
  expect(metadata.status()).toBe(200);
  expect(metadata.headers()["cache-control"]).toBe("no-store");
  const body: unknown = await metadata.json();
  expect(JSON.stringify(body)).not.toMatch(/private_notes|ciphertext|wrapped_key|password|username/);
  await expect(page.getByRole("heading", { name: "commerce.orders" })).toBeVisible();
  await expect(page.getByText("Visible primary key: id", { exact: true })).toBeVisible();
  await expect(page.getByText("private_notes", { exact: true })).toHaveCount(0);
  await page.getByLabel("Catalog source UUID").fill(crypto.randomUUID());
  await expect(page.getByRole("heading", { name: "commerce.orders" })).toHaveCount(0);
  await page.getByRole("button", { name: "Read catalog" }).click();
  await expect(page.getByRole("alert")).toContainText("explicit column policy");
  await expect(page.getByRole("heading", { name: "commerce.orders" })).toHaveCount(0);
  expect(await page.evaluate(() => sessionStorage.length)).toBe(0);
  expect(await page.evaluate(() => Object.keys(localStorage).some((key) => /catalog|metadata|token/i.test(key)))).toBe(false);
  await page.getByRole("link", { name: "Protected input", exact: true }).click();
  await page.getByLabel("Protected question").fill("Synthetic browser question, storage only.");
  const submission = page.waitForResponse((response) =>
    response.url().endsWith("/api/v1/questions") && response.request().method() === "POST");
  await page.getByRole("button", { name: "Store encrypted input" }).click();
  const stored = await submission;
  expect(stored.status()).toBe(201);
  const receipt: unknown = await stored.json();
  expect(JSON.stringify(receipt)).not.toMatch(/Synthetic browser question|ciphertext|wrapped_key/);
  await expect(page.getByLabel("Protected question")).toHaveValue("");
  await expect(page.getByRole("status")).toContainText("Input stored only");
});
