import type { Page } from "@playwright/test";
import { attemptId, BULK_ATTEMPT, BULK_BYTES, EARLIER_ATTEMPT, FAILED, FAILED_ATTEMPT, jobId, LIVE, LIVE_ATTEMPT, PASSED, runId } from "../fake/data.ts";
import { bulkLine, bulkLog } from "../fake/log.ts";
import { expect, listening, test } from "./base.ts";

const log = (page: Page) => page.getByRole("region", { name: /^Log of/ });
const selected = (page: Page) => page.getByRole("region", { name: "Selected lines" });
const head = (page: Page, step: string) => log(page).locator(".log-head > [aria-expanded]").filter({ hasText: step });
const lines = (from: number, to: number) => Array.from({ length: to - from + 1 }, (_, i) => `live line ${String(from + i).padStart(4, "0")}`);

/** Saving one: 256 MiB take 3 s on an idle machine and a minute on one where sixteen tests do the same. */
const WHOLE_LOG = 120_000;

/** Every line the browser holds, from top to bottom, read by scrolling through the view. */
async function heldLines(page: Page): Promise<string[]> {
  return log(page).evaluate(async (port) => {
    const held = new Map<string, string>();
    for (let top = 0; ; top += port.clientHeight / 2) {
      port.scrollTop = top;
      await new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve)));
      for (const row of port.querySelectorAll<HTMLElement>(".log-row")) {
        held.set(row.dataset.spot!, row.querySelector(".log-text")!.textContent!);
      }
      if (port.scrollTop + port.clientHeight >= port.scrollHeight) break;
    }
    return [...held.values()];
  });
}

test("a live log is followed, and scrolling up lets go", async ({ page, fake }) => {
  await page.goto(`/runs/${LIVE}?attempt=${LIVE_ATTEMPT}`);
  await expect(page.getByRole("button", { name: "Following" })).toBeVisible();
  await fake("log", { attempt: LIVE_ATTEMPT, lines: lines(1, 100) });
  await expect(log(page).getByText("live line 0100")).toBeInViewport();

  await log(page).hover();
  await page.mouse.wheel(0, -600);
  await expect(page.getByRole("button", { name: "Follow", exact: true })).toBeVisible();
  const top = await log(page).evaluate((port) => port.scrollTop);
  await fake("log", { attempt: LIVE_ATTEMPT, lines: lines(101, 200) });
  await page.waitForTimeout(500);
  expect(await log(page).evaluate((port) => port.scrollTop)).toBe(top);

  await page.getByRole("button", { name: "Follow", exact: true }).click();
  await expect(log(page).getByText("live line 0200")).toBeInViewport();
});

test("a window that grows does not end the following", async ({ page, fake }) => {
  await page.goto(`/runs/${LIVE}?attempt=${LIVE_ATTEMPT}`);
  await fake("log", { attempt: LIVE_ATTEMPT, lines: lines(1, 100) });
  await expect(log(page).getByText("live line 0100")).toBeInViewport();
  // The browser may tell of the scroll before it tells of the size, which it does here.
  await log(page).evaluate((port) => {
    port.style.flex = "none";
    port.style.height = `${port.clientHeight + 100}px`;
    port.scrollTop += 1;
    port.dispatchEvent(new Event("scroll"));
  });
  await page.waitForTimeout(300);
  await expect(page.getByRole("button", { name: "Following" })).toBeVisible();
});

test("a link to a line of a live log shows that line and still receives what comes", async ({ page, fake }) => {
  await fake("log", { attempt: LIVE_ATTEMPT, lines: lines(1, 80) });
  await page.goto(`/runs/${LIVE}?attempt=${LIVE_ATTEMPT}&seq=20`);
  await expect(selected(page)).toContainText("Line 20");
  await expect(log(page).locator("[aria-current]")).toContainText("case_019");
  await expect(page.getByRole("button", { name: "Follow", exact: true })).toBeVisible();
  await fake("log", { attempt: LIVE_ATTEMPT, lines: ["it went on"] });
  await expect(log(page).getByText("case_019")).toBeInViewport();
  await log(page).evaluate((port) => port.scrollTo(0, port.scrollHeight));
  await expect(log(page).getByText("it went on")).toBeInViewport();
  await expect(page.getByRole("button", { name: "Following" })).toBeVisible();
});

test("outages neither repeat nor lose a line", async ({ page, fake }) => {
  await page.goto(`/runs/${LIVE}?attempt=${LIVE_ATTEMPT}`);
  await fake("log", { attempt: LIVE_ATTEMPT, lines: lines(1, 20) });
  await expect(log(page).getByText("live line 0020")).toBeVisible();
  // The connection dies, then the controller answers with errors, then it asks for patience.
  await fake("break", { match: "/logs/stream", status: 0, times: 2 });
  await fake("break", { match: "/logs/stream", status: 502, times: 1 });
  await fake("break", { match: "/logs/stream", status: 429, times: 2, body: { code: "rate_limited", message: "busy", details: { retry_after_ms: 1200 } } });
  await fake("cut");
  await fake("log", { attempt: LIVE_ATTEMPT, lines: lines(21, 40) });
  await expect(page.getByText(/^Not live since \d\d:\d\d\. Connecting again\.$/)).toBeVisible();
  await fake("log", { attempt: LIVE_ATTEMPT, lines: lines(41, 60) });
  await expect(page.getByText(/^Not live since .* The controller is busy\./)).toBeVisible({ timeout: 15_000 });
  await fake("log", { attempt: LIVE_ATTEMPT, lines: lines(61, 80), finish: true });
  await expect(page.getByText("End of the log.")).toBeVisible({ timeout: 15_000 });
  const held = (await heldLines(page)).filter((text) => text.startsWith("live line"));
  expect(held).toEqual(lines(1, 80));
});

test("a log that has not begun is waited for", async ({ page, fake }) => {
  await page.goto(`/runs/${LIVE}?attempt=${attemptId(13)}`);
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Keep deliveries in order when GitHub sends them twice");
  await expect(page.getByText(/^The job is being set up, for .+ now: its code, the image \S+ and its caches\.$/)).toBeVisible();
  await fake("log", { attempt: attemptId(13), step: 0, lines: ["first words"] });
  await expect(log(page).getByText("first words")).toBeVisible();
  await expect(page.getByText("New lines appear here.")).toBeVisible();
});

test("a log without its end, with a gap, or past its time says which", async ({ page }) => {
  await page.goto(`/runs/${runId(5)}?attempt=${attemptId(51)}`);
  await expect(log(page).getByText("store::case_009")).toBeVisible();
  await expect(page.getByText("The worker was lost. Its log has no end.")).toBeVisible();
  // Its last line is not what went wrong.
  await expect(page.getByRole("button", { name: "Jump to the error" })).toHaveCount(0);
  await page.goto(`/runs/${runId(8)}?attempt=${attemptId(81)}`);
  await expect(page.getByText("Some of it was lost")).toBeVisible();
  await expect(log(page).getByText("Frames 10 to 13 were lost")).toBeVisible();
  await page.goto(`/runs/${runId(63)}?attempt=${attemptId(631)}`);
  await expect(page.getByText("This log was deleted")).toBeVisible();
});

test("a hidden log lets go of the controller and goes on when it is seen again", async ({ page, fake }) => {
  test.setTimeout(60_000);
  await page.goto(`/runs/${LIVE}?attempt=${LIVE_ATTEMPT}`);
  await expect(log(page).getByText("case_030")).toBeVisible();
  const turn = (state: string) =>
    page.evaluate((state) => {
      Object.defineProperty(document, "visibilityState", { value: state, configurable: true });
      document.dispatchEvent(new Event("visibilitychange"));
    }, state);
  const opened = async () => (await fake("seen")).filter((each: string) => each.includes("/logs/stream")).length;
  // The lines are there from the server, before the page follows them.
  await expect.poll(opened).toBe(1);
  await turn("hidden");
  await page.waitForTimeout(6000);
  await fake("log", { attempt: LIVE_ATTEMPT, lines: ["while nobody looked"] });
  await page.waitForTimeout(500);
  await expect(log(page).getByText("while nobody looked")).toHaveCount(0);
  expect(await opened()).toBe(1);
  await turn("visible");
  await expect(log(page).getByText("while nobody looked")).toBeVisible();
  expect(await opened()).toBe(2);
});

test("256 MiB of log are read end to end in bounded memory", async ({ page }) => {
  test.setTimeout(240_000);
  await page.goto(`/runs/${PASSED}?attempt=${BULK_ATTEMPT}`);
  await head(page, "prepare").click();
  await expect(log(page).getByText(bulkLine(1))).toBeVisible();
  await head(page, "unit tests").click();
  const session = await page.context().newCDPSession(page);
  const heap = async () => {
    await session.send("HeapProfiler.collectGarbage");
    return (await session.send("Runtime.getHeapUsage")).usedSize;
  };
  const start = await heap();
  let most = 0;

  // Read forward as fast as pages arrive: 40 MiB is more than twice what the window may hold.
  const lineBytes = bulkLine(1).length + 1;
  const goal = Math.ceil((40 << 20) / lineBytes);
  let seen = 0;
  while (seen < goal) {
    seen = await log(page).evaluate(async (port) => {
      port.scrollTop = port.scrollHeight;
      await new Promise((resolve) => setTimeout(resolve, 60));
      return Number([...port.querySelectorAll(".log-number")].at(-1)!.textContent);
    });
    if (Math.random() < 0.05) most = Math.max(most, await heap());
  }
  most = Math.max(most, await heap());
  const rows = await log(page).evaluate((port) => port.querySelectorAll("*").length);

  // The end is one step away, whatever lies between, and so is the start.
  const last = Math.ceil((256 << 20) / (lineBytes * 200)) * 200;
  await log(page).focus();
  await page.keyboard.press("End");
  await expect(log(page).getByText(bulkLine(last))).toBeInViewport();
  await page.keyboard.press("Home");
  await expect(log(page).getByText(bulkLine(1))).toBeInViewport();
  most = Math.max(most, await heap());

  console.log(`log view heap: ${(start / 2 ** 20).toFixed(1)} MiB at the start, at most ${(most / 2 ** 20).toFixed(1)} MiB; ${rows} elements`);
  expect(most - start).toBeLessThan(80 * 2 ** 20);
  expect(rows).toBeLessThan(600);
});

test("reading backwards reaches earlier lines without a jump", async ({ page }) => {
  // Some 330 steps, which wait for the browser to draw: 7 s on an idle machine, minutes on a starved one.
  test.setTimeout(180_000);
  await page.goto(`/runs/${PASSED}?attempt=${BULK_ATTEMPT}&seq=1200`);
  await expect(log(page).locator("[aria-current]")).toContainText(bulkLine(1199 * 200 + 1));
  // Each look must find lines from before the last one, and no more of them than were scrolled: the view never jumps while it grows at the top.
  const jumps = await log(page).evaluate(async (port) => {
    const top = async () => {
      for (;;) {
        const { top, bottom } = port.getBoundingClientRect();
        const row = [...port.querySelectorAll(".log-row")].find((each) => each.getBoundingClientRect().bottom > top + 1);
        if (row && row.getBoundingClientRect().top < bottom) return Number(row.querySelector(".log-text")!.textContent!.slice(0, 9));
        // On a busy machine several steps pass before the view is drawn again, and its rows are still those far below.
        await new Promise(requestAnimationFrame);
      }
    };
    const jumps: string[] = [];
    const rowHeight = port.querySelector(".log-row")!.getBoundingClientRect().height;
    let at = await top();
    for (const start = performance.now(); at > 180_000; ) {
      if (performance.now() - start > 150_000) return [`only reached line ${at}`];
      const by = port.clientHeight * 8;
      port.scrollBy(0, -by);
      await new Promise((resolve) => setTimeout(resolve, 20));
      const now = await top();
      if (now > at || at - now > by / rowHeight + 1) jumps.push(`${at} to ${now}`);
      at = now;
    }
    return jumps;
  });
  expect(jumps).toEqual([]);
});

test("a search finds, steps through and says how many there are", async ({ page }) => {
  await page.goto(`/runs/${FAILED}?attempt=${FAILED_ATTEMPT}`);
  await expect(log(page).getByText("case_019")).toBeVisible();
  await listening(page);
  await page.keyboard.press("/");
  await page.keyboard.type("case_01");
  await expect(page.getByText(/^\d+ of 10$/)).toBeVisible();
  const at = async () => Number((await page.getByText(/^\d+ of 10$/).textContent())!.split(" ")[0]);
  const first = await at();
  await page.keyboard.press("Enter");
  await expect.poll(at).toBe((first % 10) + 1);
  await page.getByRole("button", { name: "Previous match" }).click();
  await expect.poll(at).toBe(first);
  // The browser marks them, without an element for any.
  expect(await page.evaluate(() => [CSS.highlights.get("log-hit")!.size, [...CSS.highlights.get("log-current")!].map(String)])).toEqual([9, ["case_01"]]);

  await page.getByRole("searchbox").fill("not there at all");
  await expect(page.getByText("Not in this log")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("searchbox")).toHaveValue("");
});

test("a match in a folded step opens it", async ({ page }) => {
  await page.goto(`/runs/${FAILED}?attempt=${FAILED_ATTEMPT}`);
  await expect(head(page, "prepare")).toHaveAttribute("aria-expanded", "false");
  await page.getByRole("searchbox").fill("rustc 1.97");
  await expect(log(page).getByText("rustc 1.97.0")).toBeInViewport();
  await expect(head(page, "prepare")).toHaveAttribute("aria-expanded", "true");
});

test("a failed search says so instead of finding nothing", async ({ page, fake }) => {
  await page.goto(`/runs/${FAILED}?attempt=${FAILED_ATTEMPT}`);
  await fake("break", { match: "/logs/search", times: 1 });
  await page.getByRole("searchbox").fill("case");
  await expect(page.getByText("The search stopped: the store is unavailable")).toBeVisible();
});

test("lines are selected by hand or by keyboard, and the address follows", async ({ page, context }) => {
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await page.goto(`/runs/${FAILED}?attempt=${FAILED_ATTEMPT}`);
  await log(page).locator(".log-number").getByText("24", { exact: true }).click();
  await expect(selected(page)).toContainText("Line 24");
  const address = page.url();
  expect(address).toMatch(new RegExp(`/runs/${FAILED}/jobs/${jobId(22)}\\?attempt=${FAILED_ATTEMPT}#24$`));
  await page.reload();
  await expect(selected(page)).toContainText("Line 24");
  await expect(log(page).locator("[aria-current]")).toHaveCount(1);
  expect(page.url()).toBe(address);

  await log(page).locator(".log-number").getByText("21", { exact: true }).click({ modifiers: ["Shift"] });
  await expect(selected(page)).toContainText("21 to 24, 4 lines");
  await page.reload();
  await expect(selected(page)).toContainText("21 to 24, 4 lines");
  await selected(page).getByRole("button", { name: "Copy text" }).click();
  await expect(selected(page).getByRole("button", { name: "Copied" })).toBeVisible();
  const copied = await page.evaluate(() => navigator.clipboard.readText());
  expect(copied.split("\n")).toHaveLength(4);
  expect(copied).not.toMatch(/^2[1-4]/m);

  await log(page).locator(".log-number").getByText("24", { exact: true }).click();
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("Shift+ArrowDown");
  await expect(selected(page)).toContainText("25 to 26, 2 lines");
  await page.keyboard.press("Escape");
  await expect(selected(page)).toBeHidden();
  await expect(page).toHaveURL(new RegExp(`/runs/${FAILED}/jobs/${jobId(22)}\\?attempt=${FAILED_ATTEMPT}$`));
});

test("text that is marked with the pointer is copied without the numbers", async ({ page, context }) => {
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await page.goto(`/runs/${FAILED}?attempt=${FAILED_ATTEMPT}`);
  await expect(log(page).getByText("case_018")).toBeVisible();
  await log(page).evaluate((port) => {
    const of = (text: string) => [...port.querySelectorAll(".log-text")].find((each) => each.textContent!.includes(text))!;
    getSelection()!.setBaseAndExtent(of("case_018"), 0, of("case_020"), of("case_020").childNodes.length);
  });
  await page.keyboard.press("Control+c");
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe([18, 19, 20].map((n) => `test intake::case_0${n} ... ok`).join("\n"));
});

test("the page opens at the error and goes back to it", async ({ page }) => {
  await page.goto(`/runs/${FAILED}?attempt=${FAILED_ATTEMPT}`);
  const error = log(page).getByText("a retried delivery must not start a second run");
  await expect(error).toBeInViewport();
  await expect(selected(page)).toBeHidden();
  await head(page, "unit tests").click();
  await expect(error).toBeHidden();
  await page.keyboard.press("e");
  await expect(error).toBeInViewport();
});

test("a folded step keeps its place, and wrapping keeps the line that is read", async ({ page }) => {
  await page.goto(`/runs/${PASSED}?attempt=${BULK_ATTEMPT}&seq=1200`);
  const line = log(page).locator("[aria-current]");
  await expect(line).toContainText(bulkLine(1199 * 200 + 1));
  // Within the log: what stands above it may take more lines when the window is narrower.
  const top = async () => (await line.boundingBox())!.y - (await log(page).boundingBox())!.y;
  const before = await top();
  await page.getByRole("button", { name: "Wrap long lines" }).click();
  await page.setViewportSize({ width: 800, height: 800 });
  await expect(line).toBeInViewport();
  expect(Math.abs((await top()) - before)).toBeLessThan(60);
  await page.getByRole("button", { name: "Show times" }).click();
  await expect(log(page).locator(".log-time").filter({ hasText: /\d:\d\d/ }).first()).toBeVisible();
  await expect(line).toBeInViewport();
  // The choice is there before the page is.
  await page.reload();
  await expect(page.getByRole("button", { name: "Wrap long lines" })).toHaveAttribute("aria-pressed", "true");
  await page.getByRole("button", { name: "Show the time of day" }).click();
  await expect(log(page).locator(".log-time").filter({ hasText: /^\d\d:\d\d:\d\d$/ }).first()).toBeVisible();
  await page.getByRole("button", { name: "Hide times" }).click();
  await expect(log(page).locator(".log-time")).toHaveCount(0);
});

test("a log takes the whole window, and nothing under it is reached", async ({ page }) => {
  await page.goto(`/runs/${PASSED}?attempt=${BULK_ATTEMPT}&seq=1200`);
  await expect(log(page).locator("[aria-current]")).toBeInViewport();
  await listening(page, '[aria-label="Full screen"]');
  await page.keyboard.press("z");
  const window = page.viewportSize()!;
  await expect.poll(async () => (await page.getByRole("toolbar", { name: "Log" }).boundingBox())).toMatchObject({ x: 0, y: 0, width: window.width });
  const lines = (await log(page).boundingBox())!;
  expect(lines.y + lines.height).toBe(window.height);
  await expect(log(page).locator("[aria-current]")).toBeInViewport();
  await expect(page.getByRole("heading", { level: 1 })).toBeHidden();
  // The first Escape ends the selection, which was there before.
  await page.keyboard.press("Escape");
  await expect(page.getByRole("heading", { level: 1 })).toBeHidden();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
});

test("the line is on the screen before the page listens", async ({ page }) => {
  await page.route("**/*.js", (route) => route.abort());
  await page.goto(`/runs/${FAILED}?attempt=${FAILED_ATTEMPT}`);
  await expect(log(page).getByText("a retried delivery must not start a second run")).toBeInViewport();
  await page.goto(`/runs/${PASSED}?attempt=${BULK_ATTEMPT}&seq=1200`);
  await expect(log(page).getByText(bulkLine(1199 * 200 + 1))).toBeInViewport();
});

test("an earlier attempt comes with the lines of the step that failed", async ({ page }) => {
  await page.route("**/*.js", (route) => route.abort());
  await page.goto(`/runs/${FAILED}?attempt=${EARLIER_ATTEMPT}`);
  await expect(log(page).getByText("a retried delivery must not start a second run")).toBeVisible();
});

test("steps are reached from their list", async ({ page }) => {
  await page.goto(`/runs/${PASSED}?attempt=${BULK_ATTEMPT}`);
  await page.getByRole("button", { name: "Steps" }).click();
  await page.getByRole("menuitem", { name: /unit tests/ }).click();
  await expect(log(page).getByText(bulkLine(401))).toBeInViewport();
});

test("the whole log can be saved", async ({ page }) => {
  await page.goto(`/runs/${FAILED}?attempt=${FAILED_ATTEMPT}`);
  const saving = page.waitForEvent("download");
  await page.getByRole("link", { name: "Download the log" }).click();
  const chunks: Buffer[] = [];
  for await (const chunk of await (await saving).createReadStream()) chunks.push(chunk as Buffer);
  const text = Buffer.concat(chunks).toString();
  expect(text).toMatch(/^Fetching the toolchain\n/);
  expect(text).toContain("case_020");
});

/**
 * Reads what the link saves, and throws when it is cut off. Not with the browser: it syncs a file before it calls it
 * saved, and 256 MiB on their way to the disk hold up the small files that other tests save meanwhile.
 */
async function saved(page: Page) {
  const link = await page.getByRole("link", { name: "Download the log" }).getAttribute("href");
  const answer = await fetch(new URL(link!, page.url()), { headers: { cookie: "__Host-sentinel_session=fake" } });
  expect(answer.status).toBe(200);
  let size = 0;
  let end = "";
  for await (const chunk of answer.body!) {
    size += chunk.length;
    end = (end + Buffer.from(chunk.subarray(-200)).toString()).slice(-200);
  }
  return { size, end };
}

test("a log of 257 pages is saved to its end", async ({ page }) => {
  test.setTimeout(WHOLE_LOG);
  await page.goto(`/runs/${PASSED}?attempt=${BULK_ATTEMPT}`);
  const { size, end } = await saved(page);
  const { lines } = bulkLog(BULK_BYTES);
  expect(size).toBe(lines * (bulkLine(1).length + 1));
  expect(end.endsWith(`\n${bulkLine(lines)}\n`)).toBe(true);
});

test("a slow page and one that fails once do not cut a saved log off, one that keeps failing does", async ({ page, fake }) => {
  test.setTimeout(3 * WHOLE_LOG);
  await page.goto(`/runs/${PASSED}?attempt=${BULK_ATTEMPT}`);
  const PAGE = /logs\?after=[1-9]\d*&limit=500$/;
  const { size } = await saved(page);
  const pages = ((await fake("seen")) as string[]).filter((each) => PAGE.test(each)).map((each) => each.split("?")[1]!);
  expect(pages.length).toBeGreaterThan(1);
  await fake("break", { match: pages[1], status: 503, times: 2 });
  const saving = page.waitForEvent("download");
  await page.getByRole("link", { name: "Download the log" }).click();
  expect(await (await saving).failure()).not.toBeNull();
  await fake("break", { match: pages[1], status: 503 });
  await fake("slow", { match: pages[0], ms: 11_000 });
  expect((await saved(page)).size).toBe(size);
});

test("a step has an address, which opens it", async ({ page, context }) => {
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await page.goto(`/runs/${PASSED}?attempt=${BULK_ATTEMPT}`);
  await page.getByRole("button", { name: "Steps" }).click();
  await page.getByRole("menuitem", { name: /unit tests/ }).click();
  const address = page.url();
  expect(address).toMatch(new RegExp(`/jobs/[^/]+\\?attempt=${BULK_ATTEMPT}#step-unit%20tests$`));
  await head(page, "unit tests").hover();
  await log(page).getByRole("button", { name: "Copy link to the step unit tests" }).click();
  await expect(log(page).getByText("Copied").first()).toBeVisible();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(address);
  await expect(head(page, "unit tests")).toHaveAttribute("aria-expanded", "true");

  await page.goto("/runs");
  await page.goto(address);
  await expect(log(page).getByText(bulkLine(401))).toBeInViewport();
  await expect(head(page, "unit tests")).toHaveAttribute("aria-expanded", "true");
});

test("the logs of all jobs can be saved as one text", async ({ page, request }) => {
  await page.goto(`/runs/${FAILED}`);
  await page.getByRole("button", { name: "More", exact: true }).click();
  const saving = page.waitForEvent("download");
  await page.getByRole("menuitem", { name: "Download all logs" }).click();
  const saved = await saving;
  expect(saved.suggestedFilename()).toMatch(/^app-\d+\.log$/);
  const chunks: Buffer[] = [];
  for await (const chunk of await saved.createReadStream()) chunks.push(chunk as Buffer);
  const text = Buffer.concat(chunks).toString();
  expect(text).toMatch(/^acme\/app #\d+: Failed\n/);
  expect(text.indexOf("===== test: Failed")).toBeGreaterThan(0);
  expect(text.indexOf("===== test: Failed")).toBeLessThan(text.indexOf("===== lint: Passed"));
  expect(text).toContain("case_020");
  expect(text).not.toContain("\x1b");
  // Without a session the controller refuses, and so does this.
  expect((await request.get(`/runs/${FAILED}/log`, { headers: { cookie: "" }, maxRedirects: 0 })).ok()).toBe(false);
});

test("nothing moves while the log loads, and nothing is asked for at rest", async ({ page, fake }) => {
  await page.addInitScript(() => {
    (window as unknown as { shifts: number }).shifts = 0;
    new PerformanceObserver((list) => {
      for (const entry of list.getEntries()) (window as unknown as { shifts: number }).shifts += (entry as unknown as { value: number }).value;
    }).observe({ type: "layout-shift", buffered: true });
  });
  await page.goto(`/runs/${LIVE}?attempt=${LIVE_ATTEMPT}`);
  await expect(log(page).getByText("case_030")).toBeVisible();
  // Those of the work, of the run and of its log.
  await expect.poll(async () => (await fake("seen")).filter((each: string) => /\/(events|stream)$/.test(each)).length).toBe(3);
  await page.waitForTimeout(1000);
  expect(await page.evaluate(() => (window as unknown as { shifts: number }).shifts)).toBeLessThan(0.02);
  const asked = (await fake("seen")).length;
  await page.waitForTimeout(3000);
  expect((await fake("seen")).length).toBe(asked);
});

test("an earlier attempt keeps its job's name and is called what it is", async ({ page }) => {
  await page.goto(`/runs/${FAILED}?attempt=${EARLIER_ATTEMPT}`);
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Retry deliveries without starting a second run");
  await expect(log(page)).toHaveAccessibleName("Log of test");
  await expect(page.getByRole("button", { name: "Attempt 1" })).toBeVisible();
  await head(page, "prepare").click();
  await expect(log(page).getByText("Fetching the toolchain")).toBeVisible();
});