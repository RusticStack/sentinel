import { FAILED, FAILED_ATTEMPT } from "../fake/data.ts";
import { expect, test } from "./base.ts";

test("the server's memory does not grow with the pages it has sent", async ({ baseURL }) => {
  // How long all of it takes says how fast the machine is. A server that has stopped answering is found by one page.
  test.setTimeout(0);
  // The server under test may use 80 MiB of heap (`playwright.config.ts`); it needs about 45. When pages are kept in
  // memory, which depends on how they overlap, it mostly runs out within a thousand of them and drops every connection.
  // Connections stay open between pages, as a reverse proxy's do.
  const pages = ["/runs", `/runs/${FAILED}`, `/runs/${FAILED}?attempt=${FAILED_ATTEMPT}`];
  let sent = 0;
  await Promise.all(
    Array.from({ length: 16 }, async () => {
      while (sent < 3000) {
        const response = await fetch(baseURL + pages[sent++ % pages.length]!, { headers: { cookie: "__Host-sentinel_session=fake" }, signal: AbortSignal.timeout(60_000) });
        expect(response.status).toBe(200);
        await response.arrayBuffer();
      }
    }),
  );
});
