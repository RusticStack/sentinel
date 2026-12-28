/**
 * The controller's time, for the server's parts and the browser's. A computer whose own clock is wrong would otherwise
 * see a run that began in the future.
 */
let ahead = 0;

/** Clocks that are kept by NTP agree better than one answer on its way can tell. */
const TRUSTED_MS = 2000;

export const now = () => Date.now() + ahead;

/** Takes over the server's time, which was read `agoMs` ago. */
export function setNow(serverMs: number, agoMs: number) {
  const off = serverMs + agoMs - Date.now();
  ahead = Math.abs(off) > TRUSTED_MS ? off : 0;
}
