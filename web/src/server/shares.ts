/**
 * Slots that all callers share. A slot is held as long as the controller takes to answer what its caller asked, so no
 * caller takes the last: there is always one that only another can have. The rest wait, in the order they came.
 */
export function shares(slots: number) {
  let running = 0;
  const held = new Map<string, number>();
  const waiting: { caller: string; start: () => void }[] = [];

  const free = (caller: string) => running < slots && (held.get(caller) ?? 0) < slots - 1;

  function take(caller: string) {
    running++;
    held.set(caller, (held.get(caller) ?? 0) + 1);
  }

  function giveBack(caller: string) {
    running--;
    const left = (held.get(caller) ?? 1) - 1;
    if (left > 0) held.set(caller, left);
    else held.delete(caller);
    // One place came free, for one of those who wait. Whoever comes later finds none that somebody waiting could have.
    const next = waiting.findIndex((other) => free(other.caller));
    const [other] = next < 0 ? [] : waiting.splice(next, 1);
    if (other) {
      take(other.caller);
      other.start();
    }
  }

  return async function slot<T>(caller: string, work: () => Promise<T>): Promise<T> {
    if (free(caller)) take(caller);
    else await new Promise<void>((start) => waiting.push({ caller, start }));
    try {
      return await work();
    } finally {
      giveBack(caller);
    }
  };
}
