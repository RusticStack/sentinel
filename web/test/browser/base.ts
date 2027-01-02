import { test as base, expect, type Page } from "@playwright/test";
import { serving } from "../serving.ts";

export { expect } from "@playwright/test";

export interface Fake {
  /** Changes or breaks the fake controller; see `control` in `test/fake/controller.ts`. */
  (what: string, body?: object): Promise<any>;
}

/** Keys do something once the page's script runs, which is after the page is drawn. A key of a part that is streamed waits for that `part`. */
export const listening = (page: Page, part = '[aria-keyshortcuts="["]') => page.waitForFunction((part) => Object.keys(document.querySelector(part) ?? {}).some((key) => key.startsWith("__react")), part);

/**
 * Until the page hears of changes. All its other listeners are there by then. A change that is made before reaches it
 * too, but a test that counts requests, moves a pointer or hides the tab has to know from when on.
 */
export const follows = (fake: Fake) => expect.poll(async () => ((await fake("seen")) as string[]).some((each) => each.includes("/api/v1/events"))).toBe(true);

interface Fixtures {
  fake: Fake;
  /** Whether the browser starts with a session. */
  signedIn: boolean;
  /** Messages of the page's own errors; every test fails on one it did not expect. */
  pageErrors: string[];
}

export const test = base.extend<Fixtures, { origin: string }>({
  // A test changes what the controller answers, so no two may share one.
  origin: [
    async ({}, use) => {
      const { origin, stop } = await serving(undefined, { NODE_OPTIONS: "--max-old-space-size=80" });
      await use(origin);
      stop();
    },
    { scope: "worker" },
  ],
  baseURL: ({ origin }, use) => use(origin),
  signedIn: [true, { option: true }],
  fake: [
    async ({ request, context, signedIn, baseURL }, use) => {
      const fake: Fake = async (what, body = {}) => (await request.post(`/__fake/${what}`, { data: body })).json();
      await fake("reset");
      if (signedIn) {
        await context.addCookies([{ name: "sentinel-scope", value: "*", url: baseURL! }, { name: "__Host-sentinel_session", value: "fake", url: baseURL!.replace("http:", "https:"), secure: true, httpOnly: true, sameSite: "Strict" }]);
      }
      await use(fake);
    },
    { auto: true },
  ],
  pageErrors: [
    async ({ page }, use) => {
      const errors: string[] = [];
      page.on("pageerror", (error) => errors.push(`${page.url()}: ${error.message}`));
      page.on("console", (message) => {
        // Refused requests are part of the scenarios; a policy violation or a broken render never is.
        if (message.type() === "error" && !message.text().startsWith("Failed to load resource")) errors.push(`${page.url()}: ${message.text()}`);
      });
      // React says only that a node was not where it had left it. This says which one, and where it is.
      await page.addInitScript(() => {
        const about = (node: unknown) => (node instanceof Element ? node.outerHTML : node instanceof Node ? `${node.nodeName} ${node.nodeValue}` : String(node)).slice(0, 300);
        for (const name of ["removeChild", "insertBefore"] as const) {
          const real = Node.prototype[name] as (...args: unknown[]) => unknown;
          Object.assign(Node.prototype, {
            [name](this: Node, ...args: unknown[]) {
              try {
                return real.apply(this, args);
              } catch (error) {
                console.error(`${name} of ${args.map((arg) => `${about(arg)}, which is in ${about(arg instanceof Node ? arg.parentNode : null)}`).join(" and ")}, asked of ${about(this)}`);
                throw error;
              }
            },
          });
        }
      });
      await use(errors);
      base.expect(errors).toEqual([]);
    },
    { auto: true },
  ],
});

/** How far things have moved since the page began, not counting what the reader set off, and which they were. */
export const shiftOf = (page: Page) =>
  page.evaluate(
    () =>
      new Promise<{ total: number; moved: string }>((resolve) => {
        interface Shift extends PerformanceEntry {
          value: number;
          hadRecentInput: boolean;
          sources: { node: Node | null; previousRect: DOMRect; currentRect: DOMRect }[];
        }
        let total = 0;
        const moved: string[] = [];
        new PerformanceObserver((list) => {
          for (const { value, hadRecentInput, sources } of list.getEntries() as Shift[]) {
            if (hadRecentInput) continue;
            total += value;
            for (const { node, previousRect: from, currentRect: to } of sources) moved.push(`${node?.nodeName} "${node?.textContent?.slice(0, 40)}" from ${from.x},${from.y} to ${to.x},${to.y}`);
          }
        }).observe({ type: "layout-shift", buffered: true });
        setTimeout(() => resolve({ total, moved: moved.join("; ") }), 100);
      }),
  );
