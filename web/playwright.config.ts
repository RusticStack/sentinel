import { defineConfig, devices } from "@playwright/test";

/** Another one lets two suites run on one machine. */
const PORT = process.env.WEB_TEST_PORT ?? "4310";
const origin = `http://127.0.0.1:${PORT}`;

export default defineConfig({
  testDir: "test/browser",
  // One fake controller serves them all, and each test resets it.
  workers: 1,
  retries: 0,
  timeout: 30_000,
  expect: { timeout: 7_000 },
  reporter: "line",
  use: { ...devices["Desktop Chrome"], baseURL: origin, trace: "retain-on-failure" },
  webServer: { command: "node test/serve.ts", url: `${origin}/healthz`, stdout: "ignore", env: { PORT, NODE_OPTIONS: "--max-old-space-size=80" } },
});
