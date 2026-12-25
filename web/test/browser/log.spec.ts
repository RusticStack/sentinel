import type { Page } from "@playwright/test";
import { attemptId, BULK_ATTEMPT, EARLIER_ATTEMPT, FAILED, FAILED_ATTEMPT, LIVE, LIVE_ATTEMPT, PASSED, runId } from "../fake/data.ts";
import { bulkLine } from "../fake/log.ts";
import { expect, test } from "./base.ts";

const log = (page: Page) => page.getByRole("region", { name: /^Log of/ });
const lines = (from: number, to: number) => Array.from({ length: to - from + 1 }, (_, i) => `live line ${String(from + i).padStart(4, "0")}`);

/** Every line the browser holds, from top to bottom, read by scrolling through the view. */
async function heldLines(page: Page): Promise<string[]> {
  return log(page).evaluate(async (port) => {
    const held = new Map<number, string>();
    for (let top = 0; ; top += port.clientHeight / 2) {
      port.scrollTop = top;
      await new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve)));
      for (const row of port.querySelectorAll<HTMLElement>(".log-row")) {
        held.set(new DOMMatrix(getComputedStyle(row).transform).m42, row.querySelector(".log-text")!.textContent!);
      }
      if (port.scrollTop + port.clientHeight >= port.scrollHeight) break;
    }
    return [...held].sort(([a], [b]) => a - b).map(([, text]) => text);
  });
}

test("a live log is followed, and scrolling up lets go", async ({ page, fake }) => {
  await page.goto(`/runs/${LIVE}/logs/${LIVE_ATTEMPT}`);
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

test("a link to a line of a live log shows that line and still receives what comes", async ({ page, fake }) => {
  await fake("log", { attempt: LIVE_ATTEMPT, lines: lines(1, 80) });
  await page.goto(`/runs/${LIVE}/logs/${LIVE_ATTEMPT}?seq=20`);
  const selected = page.getByRole("region", { name: "Selected line" });
  await expect(selected).toContainText("case_019");
  await expect(page.getByRole("button", { name: "Follow", exact: true })).toBeVisible();
  await fake("log", { attempt: LIVE_ATTEMPT, lines: ["it went on"] });
  await expect(log(page).getByText("case_019")).toBeInViewport();
  await log(page).evaluate((port) => port.scrollTo(0, port.scrollHeight));
  await expect(log(page).getByText("it went on")).toBeInViewport();
  await expect(page.getByRole("button", { name: "Following" })).toBeVisible();
});

test("outages neither repeat nor lose a line", async ({ page, fake }) => {
  await page.goto(`/runs/${LIVE}/logs/${LIVE_ATTEMPT}`);
  await fake("log", { attempt: LIVE_ATTEMPT, lines: lines(1, 20) });
  await expect(log(page).getByText("live line 0020")).toBeVisible();
  // The connection dies, then the controller answers with errors, then it asks for patience.
  await fake("break", { match: "/logs/stream", status: 0, times: 2 });
  await fake("break", { match: "/logs/stream", status: 502, times: 1 });
  await fake("break", { match: "/logs/stream", status: 429, times: 2, body: { code: "rate_limited", message: "busy", details: { retry_after_ms: 1200 } } });
  await fake("cut");
  await fake("log", { attempt: LIVE_ATTEMPT, lines: lines(21, 40) });
  await expect(page.getByText("The controller does not answer.")).toBeVisible();
  await fake("log", { attempt: LIVE_ATTEMPT, lines: lines(41, 60) });
  await expect(page.getByText("The controller is busy.")).toBeVisible({ timeout: 15_000 });
  await fake("log", { attempt: LIVE_ATTEMPT, lines: lines(61, 80), finish: true });
  await expect(page.getByText("The log is complete.")).toBeVisible({ timeout: 15_000 });
  const held = (await heldLines(page)).filter((text) => text.startsWith("live line"));
  expect(held).toEqual(lines(1, 80));
});

test("a log that has not begun is waited for", async ({ page, fake }) => {
  await page.goto(`/runs/${LIVE}/logs/${attemptId(13)}`);
  await expect(page.getByRole("heading", { level: 1 })).toContainText("Log of build");
  await expect(page.getByText("The job has not printed anything yet.")).toBeVisible();
  await fake("log", { attempt: attemptId(13), step: 0, lines: ["first words"] });
  await expect(log(page).getByText("first words")).toBeVisible();
  await expect(page.getByText("Live. New lines appear at the end.")).toBeVisible();
});

test("a log without its end, with a gap, or past its time says which", async ({ page }) => {
  await page.goto(`/runs/${runId(5)}/logs/${attemptId(51)}`);
  await expect(log(page).getByText("store::case_009")).toBeVisible();
  await expect(page.getByText("its worker was lost before the end of the log arrived")).toBeVisible();
  await page.goto(`/runs/${runId(8)}/logs/${attemptId(81)}`);
  await expect(page.getByText("Some output was never stored.")).toBeVisible();
  await expect(log(page).getByText("Frames 10 to 13 were never stored")).toBeVisible();
  await page.goto(`/runs/${runId(63)}/logs/${attemptId(631)}`);
  await expect(page.getByText("This log was removed because its storage time is over.")).toBeVisible();
});

test("a hidden log lets go of the controller and goes on when it is seen again", async ({ page, fake }) => {
  test.setTimeout(60_000);
  await page.goto(`/runs/${LIVE}/logs/${LIVE_ATTEMPT}`);
  await expect(log(page).getByText("case_030")).toBeVisible();
  const turn = (state: string) =>
    page.evaluate((state) => {
      Object.defineProperty(document, "visibilityState", { value: state, configurable: true });
      document.dispatchEvent(new Event("visibilitychange"));
    }, state);
  const opened = async () => (await fake("seen")).filter((each: string) => each.includes("/logs/stream")).length;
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
  await page.goto(`/runs/${PASSED}/logs/${BULK_ATTEMPT}`);
  await expect(log(page).getByText(bulkLine(1))).toBeVisible();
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
      return Number(port.querySelector(".log-row:last-child .log-number")!.textContent);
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
  await page.goto(`/runs/${PASSED}/logs/${BULK_ATTEMPT}?seq=1200`);
  await expect(page.getByRole("region", { name: "Selected line" })).toContainText(bulkLine(1199 * 200 + 1));
  // Each look must find lines from before the last one: the view never jumps while it grows at the top.
  const jumps = await log(page).evaluate(async (port) => {
    const top = async () => {
      for (;;) {
        const { top } = port.getBoundingClientRect();
        const row = [...port.querySelectorAll(".log-row")].find((each) => each.getBoundingClientRect().bottom > top + 1);
        if (row) return Number(row.querySelector(".log-text")!.textContent!.slice(0, 9));
        // On a busy machine the view may not have drawn yet.
        await new Promise(requestAnimationFrame);
      }
    };
    const jumps: string[] = [];
    let at = await top();
    for (const start = performance.now(); at > 150_000; ) {
      if (performance.now() - start > 20_000) return [`only reached line ${at}`];
      port.scrollBy(0, -port.clientHeight * 8);
      await new Promise((resolve) => setTimeout(resolve, 20));
      const now = await top();
      if (now > at || at - now > 1000) jumps.push(`${at} to ${now}`);
      at = now;
    }
    return jumps;
  });
  expect(jumps).toEqual([]);
});

test("a search finds, steps through and links its lines", async ({ page }) => {
  await page.goto(`/runs/${FAILED}/logs/${FAILED_ATTEMPT}`);
  await page.keyboard.press("/");
  await page.keyboard.type("case_01");
  await page.keyboard.press("Enter");
  await expect(page.getByText("1 of 10")).toBeVisible();
  await expect(log(page).locator("mark").first()).toHaveText("case_01");
  await page.getByRole("button", { name: "Next" }).click();
  await expect(page.getByRole("region", { name: "Selected line" })).toContainText("case_011");
  await page.getByRole("button", { name: "Previous" }).click();
  await page.getByRole("button", { name: "Previous" }).click();
  await expect(page.getByText("10 of 10")).toBeVisible();
  await expect(page).toHaveURL(/seq=21$/);

  await page.getByRole("searchbox").fill("not there at all");
  await page.keyboard.press("Enter");
  await expect(page.getByText("Not in this log")).toBeVisible();
});

test("a failed search says so instead of finding nothing", async ({ page, fake }) => {
  await page.goto(`/runs/${FAILED}/logs/${FAILED_ATTEMPT}`);
  await fake("break", { match: "/logs/search", times: 1 });
  await page.getByRole("searchbox").fill("case");
  await page.keyboard.press("Enter");
  await expect(page.getByText("The search stopped: the store is unavailable")).toBeVisible();
});

test("lines are selected by hand or by keyboard, and the address follows", async ({ page }) => {
  await page.goto(`/runs/${FAILED}/logs/${FAILED_ATTEMPT}`);
  await log(page).getByRole("link", { name: "24", exact: true }).click();
  const selected = page.getByRole("region", { name: "Selected line" });
  await expect(selected).toContainText("Line 24, step unit tests");
  const address = page.url();
  await page.reload();
  await expect(selected).toContainText("a_retry_starts_one_run");
  expect(page.url()).toBe(address);

  await log(page).focus();
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("ArrowDown");
  await expect(selected).toContainText("Line 26");
  await page.keyboard.press("Escape");
  await expect(selected).toBeHidden();
  await expect(page).toHaveURL(new RegExp(`${FAILED_ATTEMPT}$`));
});

test("steps are reached from their list", async ({ page }) => {
  await page.goto(`/runs/${PASSED}/logs/${BULK_ATTEMPT}`);
  await page.getByRole("navigation", { name: "Steps" }).getByRole("button", { name: /unit tests/ }).click();
  await expect(log(page).getByText(bulkLine(401))).toBeInViewport();
});

test("an earlier attempt keeps its job's name and is called what it is", async ({ page }) => {
  await page.goto(`/runs/${FAILED}/logs/${EARLIER_ATTEMPT}`);
  await expect(page.getByRole("heading", { level: 1 })).toContainText("Log of test");
  await expect(page.getByText("An earlier attempt")).toBeVisible();
  await expect(log(page).getByText("Fetching the toolchain")).toBeVisible();
});
