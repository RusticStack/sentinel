import AxeBuilder from "@axe-core/playwright";
import { FAILED, FAILED_ATTEMPT, LIVE, LIVE_ATTEMPT } from "../fake/data.ts";
import { spawn } from "node:child_process";
import { connect } from "node:net";
import path from "node:path";
import { freePort } from "../serving.ts";
import { expect, shiftOf, test } from "./base.ts";

const PAGES = { runs: "/runs", repository: "/repositories/repo_app", run: `/runs/${FAILED}`, "live run": `/runs/${LIVE}`, log: `/runs/${FAILED}?attempt=${FAILED_ATTEMPT}&seq=25`, "live log": `/runs/${LIVE}?attempt=${LIVE_ATTEMPT}`, summary: `/runs/${FAILED}/summary`, "live summary": `/runs/${LIVE}/summary`, "not found": "/nowhere" };

for (const theme of ["light", "dark"] as const) {
  test(`every page passes the accessibility rules in the ${theme} theme`, async ({ page }) => {
    test.setTimeout(120_000);
    await page.emulateMedia({ colorScheme: theme });
    const found: string[] = [];
    for (const [name, address] of Object.entries(PAGES)) {
      for (const width of [360, 1440]) {
        await page.setViewportSize({ width, height: 900 });
        await page.goto(address);
        await page.waitForTimeout(400);
        const { violations } = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
        for (const { id, nodes } of violations) found.push(`${name} at ${width}: ${id}: ${nodes[0]!.html.slice(0, 200)}`);
        const sideways = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
        if (sideways > 0) found.push(`${name} at ${width}: scrolls sideways by ${sideways} px`);
      }
    }
    expect(found).toEqual([]);
  });
}

test("the dialogs pass them too", async ({ page }) => {
  await page.goto(`/runs/${LIVE}`);
  for (const opener of ["Cancel run"]) {
    await page.getByRole("button", { name: opener }).click();
    await expect(page.locator("[role=alertdialog]")).toBeVisible();
    const { violations } = await new AxeBuilder({ page }).include("[role=alertdialog]").analyze();
    expect(violations.map(({ id, nodes }) => `${opener}: ${id}: ${nodes[0]!.html}`)).toEqual([]);
    await page.keyboard.press("Escape");
  }
});

test("a page is one reader's own and is never kept", async ({ page, request }) => {
  const policies = new Set<string>();
  for (let i = 0; i < 2; i++) {
    const response = (await page.goto(`/runs/${FAILED}`))!;
    const headers = response.headers();
    expect(headers["cache-control"]).toMatch(/private.*no-store/);
    expect(headers["x-content-type-options"]).toBe("nosniff");
    expect(headers["x-frame-options"]).toBe("DENY");
    expect(headers["x-powered-by"]).toBeUndefined();
    policies.add(headers["content-security-policy"]!);
  }
  expect(policies.size).toBe(2);
  for (const policy of policies) {
    expect(policy).toMatch(/script-src 'self' 'nonce-[^']+' 'strict-dynamic';/);
    // Style attributes, and nothing else.
    expect(policy.replace("; style-src-attr 'unsafe-inline';", ";")).not.toContain("unsafe-");
  }
  const aggregate = await request.get(`/aggregate/run/${FAILED}`, { headers: { cookie: "__Host-sentinel_session=fake" } });
  expect(aggregate.headers()["cache-control"]).toBe("private, no-store");
});

test("a request for another protocol is answered like any other, not left open", async () => {
  const port = await freePort();
  // Itself, not behind the proxy of these tests: that one passes no such request on.
  const server = spawn(process.execPath, [path.join(import.meta.dirname, "../../.next/standalone/server.mjs")], { stdio: "ignore", env: { ...process.env, PORT: String(port), HOST: "127.0.0.1" } });
  const ask = () =>
    new Promise<string>((resolve) => {
      const socket = connect(port, "127.0.0.1", () => socket.write("GET /_next/webpack-hmr HTTP/1.1\r\nHost: ci.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n\r\n"));
      const end = (answer: string) => (socket.destroy(), resolve(answer));
      socket.setTimeout(5000, () => end("no answer"));
      socket.on("data", (bytes) => end(String(bytes)));
      socket.on("error", () => end("not up"));
    });
  try {
    await expect.poll(ask, { timeout: 30_000 }).not.toBe("not up");
    expect(await ask()).toMatch(/^HTTP\/1\.1 404 /);
  } finally {
    server.kill();
  }
});

test("a script without the page's nonce does not run", async ({ page, pageErrors }) => {
  await page.route(`**/runs/${FAILED}`, async (route) => {
    const response = await route.fetch();
    const body = (await response.text()).replace("</head>", "<script>window.injected = true</script></head>");
    await route.fulfill({ response, body });
  });
  await page.goto(`/runs/${FAILED}`);
  await expect(page.getByRole("region", { name: "Why it failed" })).toBeVisible();
  expect(await page.evaluate(() => "injected" in window)).toBe(false);
  expect(pageErrors.splice(0).some((message) => message.includes("Content Security Policy"))).toBe(true);
});

test("the first keyboard stop skips to the content", async ({ page }) => {
  await page.goto("/");
  await page.keyboard.press("Tab");
  const skip = page.getByRole("link", { name: "Skip to content" });
  await expect(skip).toBeFocused();
  await expect(skip).toBeInViewport();
});

test("nothing on a page moves while it loads", async ({ page }) => {
  for (const address of ["/runs", `/runs/${FAILED}`, `/runs/${FAILED}?attempt=${FAILED_ATTEMPT}`]) {
    await page.goto(address);
    await page.waitForTimeout(800);
    const { total: shift, moved } = await shiftOf(page);
    console.log(`layout shift of ${address.split("?")[0]!.replace(/_[0-9a-f-]{36}/g, "")}: ${shift.toFixed(4)}`);
    expect(shift, moved).toBeLessThan(address === "/runs" ? 0.02 : 0.1);
  }
});
