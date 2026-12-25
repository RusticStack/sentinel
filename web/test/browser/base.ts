import { test as base } from "@playwright/test";

export { expect } from "@playwright/test";

export interface Fake {
  /** Changes or breaks the fake controller; see `control` in `test/fake/controller.ts`. */
  (what: string, body?: object): Promise<any>;
}

interface Fixtures {
  fake: Fake;
  /** Whether the browser starts with a session. */
  signedIn: boolean;
  /** Messages of the page's own errors; every test fails on one it did not expect. */
  pageErrors: string[];
}

export const test = base.extend<Fixtures>({
  signedIn: [true, { option: true }],
  fake: [
    async ({ request, context, signedIn, baseURL }, use) => {
      const fake: Fake = async (what, body = {}) => (await request.post(`/__fake/${what}`, { data: body })).json();
      await fake("reset");
      if (signedIn) {
        await context.addCookies([{ name: "__Host-sentinel_session", value: "fake", url: baseURL!.replace("http:", "https:"), secure: true, httpOnly: true, sameSite: "Strict" }]);
        await context.addInitScript(() => localStorage.setItem("sentinel-csrf", "fake-csrf"));
      }
      await use(fake);
    },
    { auto: true },
  ],
  pageErrors: [
    async ({ page }, use) => {
      const errors: string[] = [];
      page.on("pageerror", (error) => errors.push(error.message));
      page.on("console", (message) => {
        // Refused requests are part of the scenarios; a policy violation or a broken render never is.
        if (message.type() === "error" && !message.text().startsWith("Failed to load resource")) errors.push(message.text());
      });
      await use(errors);
      base.expect(errors).toEqual([]);
    },
    { auto: true },
  ],
});
