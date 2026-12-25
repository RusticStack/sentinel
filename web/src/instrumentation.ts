/**
 * React aborts a signal with an error at the end of every page. V8 keeps the frames of that error until its stack is
 * read, and with them the timer they ran in, which leads on to pages rendered before it. While requests overlap, those
 * chains never end and every page stays in memory, about 100 KB each. Reading the stack once turns the frames into text
 * and lets go of them. `test/browser/server.spec.ts` watches over it; without this it fails in most runs, not in all.
 */
export function register() {
  if (process.env.NEXT_RUNTIME !== "nodejs") return;
  const { abort } = AbortController.prototype;
  AbortController.prototype.abort = function (reason?: unknown) {
    abort.call(this, reason);
    const given: unknown = this.signal.reason;
    if (given instanceof Error) void given.stack;
  };
}
