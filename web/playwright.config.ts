import { defineConfig, devices } from "@playwright/test";

/** `PORT` picks another one where several checkouts are tested on one machine. */
const origin = `http://127.0.0.1:${process.env.PORT ?? 4310}`;

export default defineConfig({
  testDir: "test/browser",
  // One fake controller serves them all, and each test resets it.
  workers: 1,
  retries: 0,
  timeout: 30_000,
  expect: { timeout: 7_000 },
  reporter: "line",
  use: { ...devices["Desktop Chrome"], baseURL: origin, trace: "retain-on-failure" },
  webServer: { command: "node test/serve.ts", url: `${origin}/healthz`, stdout: "ignore", env: { NODE_OPTIONS: "--max-old-space-size=80" } },
});
