import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "./e2e",
  fullyParallel: false,
  workers: 1,
  retries: 0,
  reporter: "line",
  use: {
    baseURL: "http://localhost:8080",
    browserName: "chromium",
    trace: "off",
    screenshot: "off",
    video: "off",
  },
});
