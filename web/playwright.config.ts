import { defineConfig, devices } from "@playwright/test";

export default defineConfig({
  testDir: "test/browser",
  // One fake controller serves them all, and each test resets it.
  workers: 1,
  retries: 0,
  timeout: 30_000,
  expect: { timeout: 7_000 },
  reporter: "line",
  use: { ...devices["Desktop Chrome"], baseURL: "http://127.0.0.1:4310", trace: "retain-on-failure" },
  webServer: { command: "node test/serve.ts", url: "http://127.0.0.1:4310/healthz", stdout: "ignore", env: { NODE_OPTIONS: "--max-old-space-size=80" } },
});
