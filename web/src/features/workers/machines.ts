import type { Host, Hosts, Pools } from "@/api/administration.ts";
import type { Worker, Workers } from "@/api/work.ts";

/** A worker as the pages show it, from what its users and, for a platform administrator, its operators may read. */
export interface Machine {
  id: string;
  name: string;
  arch: string;
  pool: string;
  poolKind: "shared" | "dedicated" | null;
  connected: boolean;
  last_seen_ms: number | null;
  software: string | null;
  /** What it does for the reader's organizations; null when only its platform record can be read. */
  work: Worker | null;
  /** Its platform record; null for everybody but platform administrators. */
  host: Host | null;
}

export type Standing = "ready" | "draining" | "removing" | "offline" | "unfit";

export function standingOf({ connected, work, host }: Machine): Standing {
  if (host?.uninstall_requested_ms) return "removing";
  if (!connected) return "offline";
  if (host && !host.ready) return "unfit";
  return work?.draining ? "draining" : "ready";
}

/** Reserved and whole amounts, or null for what the worker has not reported. */
export function loadOf({ work, host }: Machine): { cpu: [number, number] | null; memory: [number, number] | null; disk: [number, number] | null } {
  const whole = host?.host.effective ?? work?.capacity;
  const held = host?.host.reserved ?? work?.held;
  const pair = (part: "cpu_millis" | "memory_bytes" | "disk_bytes"): [number, number] | null => {
    const of = whole?.[part];
    return of ? [held?.[part] ?? 0, of] : null;
  };
  return { cpu: pair("cpu_millis"), memory: pair("memory_bytes"), disk: pair("disk_bytes") };
}

/** One machine per worker, although a shared pool's worker is in the answer of every organization that may use it. */
export function merge(seen: Workers[], hosts: Hosts | null, pools: Pools | null): Machine[] {
  const machines = new Map<string, Machine>();
  for (const { pools: list } of seen) {
    for (const pool of list) {
      for (const worker of pool.workers) {
        const { id, name, arch, connected, last_seen_ms, software } = worker;
        machines.set(id, { id, name, arch, connected, last_seen_ms, software, pool: pool.name, poolKind: pool.kind, work: worker, host: null });
      }
    }
  }
  for (const host of hosts?.workers ?? []) {
    const known = machines.get(host.id);
    if (known) known.host = host;
    else {
      const { id, name, arch, connected, last_seen_ms, software } = host;
      const pool = pools?.pools.find((each) => each.id === host.pool);
      machines.set(id, { id, name, arch, connected, last_seen_ms, software, pool: pool?.name ?? host.pool, poolKind: pool?.kind ?? null, work: null, host });
    }
  }
  return [...machines.values()].sort((a, b) => (a.pool === b.pool ? (a.name < b.name ? -1 : 1) : a.pool < b.pool ? -1 : 1));
}
