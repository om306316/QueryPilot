import { expect, test } from "@playwright/test";
import { readFile } from "node:fs/promises";

test("actual synthetic API powers questions, charts, SQL and evidence exports", async ({ page }) => {
  const errors: string[] = [];
  page.on("pageerror", (error) => errors.push(error.message));
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Ask a question. Follow the evidence." })).toBeVisible();
  await expect(page.getByRole("heading", { name: "$8,500.00", exact: true })).toBeVisible();
  const response = page.waitForResponse((entry) => entry.url().endsWith("/api/v1/demo/analyze"));
  await page.getByRole("button", { name: "Analyze question" }).click();
  const analyzed = await response;
  expect(analyzed.status()).toBe(200);
  const body = await analyzed.json();
  expect(body.data.queries[0].rows).toEqual([
    { month: "2026-02", value_cents: 1000000 },
    { month: "2026-03", value_cents: 850000 },
  ]);
  await expect(page.locator(".demo-summary")).toContainText("-15.00%");
  await expect(page.locator(".demo-summary")).toContainText("Latin America");
  await expect(page.locator(".demo-chart .recharts-bar-rectangle")).toHaveCount(2);
  await page.getByText("SQL and bound parameters / Monthly recognized payments", { exact: true }).click();
  await expect(page.getByText("FROM commerce.payments p", { exact: false }).first()).toBeVisible();
  const reportDownload = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export report" }).click();
  const report = await reportDownload;
  expect(report.suggestedFilename()).toBe("querypilot-evidence.md");
  const reportPath = await report.path();
  if (!reportPath) throw new Error("Evidence download did not produce a file");
  const reportText = await readFile(reportPath, "utf8");
  expect(reportText).toContain("-15.00%");
  expect(reportText).toContain(body.data.dataset_sha256);
  expect(reportText).toContain("FROM commerce.payments p");
  const csvDownload = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export CSV" }).first().click();
  const csv = await csvDownload;
  expect(csv.suggestedFilename()).toBe("querypilot-results.csv");
  const csvPath = await csv.path();
  if (!csvPath) throw new Error("CSV download did not produce a file");
  expect(await readFile(csvPath, "utf8")).toContain('"2026-03","850000"');
  await page.getByRole("button", { name: "Show the monthly net revenue trend", exact: true }).click();
  await expect(page.locator(".demo-summary")).toContainText("15 complete calendar months");
  await expect(page.locator(".demo-chart .recharts-line-curve")).toHaveCount(1);
  const input = page.getByLabel("Your business question");
  await input.fill("Forecast revenue in Europe next month");
  await page.getByRole("button", { name: "Analyze question" }).click();
  await expect(page.getByText("CLARIFICATION NEEDED", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Export report" })).toHaveCount(0);
  await expect(page.locator(".demo-chart")).toHaveCount(0);
  expect(errors).toEqual([]);
});
