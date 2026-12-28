import { defineConfig, devices } from "@playwright/test";

export default defineConfig({
  testDir: "test/browser",
  // Each worker has a controller and a web server of its own (`test/browser/base.ts`), so tests of one file can run at once too.
  fullyParallel: true,
  retries: 0,
  timeout: 30_000,
  expect: { timeout: 7_000 },
  reporter: "line",
  use: { ...devices["Desktop Chrome"], trace: "retain-on-failure" },
});
