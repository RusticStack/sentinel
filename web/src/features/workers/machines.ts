import type { Host, Hosts, Pools } from "@/api/administration.ts";
import type { WorkersCount } from "@/api/aggregate.ts";
import type { Capacity, Worker, Workers } from "@/api/work.ts";
import { bytes } from "../../lib/format.ts";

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

/** In the order in which they need somebody. */
const STANDINGS = ["offline", "unfit", "held-off", "removing", "draining", "ready"] as const;
export type Standing = (typeof STANDINGS)[number];

export function standingOf({ connected, work, host }: Machine): Standing {
  if (host?.uninstall_requested_ms) return "removing";
  if (!connected) return "offline";
  if (host && !host.ready) return "unfit";
  if (work?.draining) return "draining";
  return work?.held_off_until_ms ? "held-off" : "ready";
}

export const byNeed = (a: Machine, b: Machine) => STANDINGS.indexOf(standingOf(a)) - STANDINGS.indexOf(standingOf(b)) || Number(b.host?.outdated ?? false) - Number(a.host?.outdated ?? false) || a.name.localeCompare(b.name, "en", { numeric: true });

/** The number alone: "0.2.0" of "sentinel 0.2.0". */
export const versionOf = ({ software }: Machine) => software?.replace(/^sentinel\s+/, "") ?? null;

/** Whether its jobs may use the network. The label is what pipelines ask for. Null where only the platform's record is there, which has no labels. */
export const hasNetwork = ({ work }: Machine): boolean | null => (work ? work.labels.includes("egress") : null);

/** Whether people other than its operator can get root on it. */
export const isExposed = ({ host, work }: Machine): boolean => host?.host.exposed ?? work?.exposed ?? false;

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

/** "24 of 64 GiB", and both units where they differ. */
export function shareOf([part, all]: [number, number]): string {
  const [some, whole] = [bytes(part), bytes(all)];
  const unit = whole.slice(whole.indexOf(" "));
  return `${some.endsWith(unit) ? some.slice(0, -unit.length) : some} of ${whole}`;
}

const both = (a: Capacity, b: Capacity, of: (x: number, y: number) => number): Capacity => ({
  cpu_millis: of(a.cpu_millis, b.cpu_millis),
  memory_bytes: of(a.memory_bytes, b.memory_bytes),
  ...(a.disk_bytes === undefined && b.disk_bytes === undefined ? {} : { disk_bytes: of(a.disk_bytes ?? 0, b.disk_bytes ?? 0) }),
});

/** A worker as two of the reader's organizations see it: each answer has that organization's jobs alone, and with `shares` its part of the machine alone. */
function together(a: Worker, b: Worker, shares: boolean): Worker {
  const sum = (x: number, y: number) => x + y;
  const capacity = a.capacity && b.capacity ? both(a.capacity, b.capacity, shares ? sum : Math.max) : (a.capacity ?? b.capacity);
  return { ...b, held_attempts: a.held_attempts + b.held_attempts, held: both(a.held, b.held, sum), capacity };
}

/** One machine per worker, although one is in the answer of every organization that may use it. */
export function merge(seen: Workers[], hosts: Hosts | null, pools: Pools | null): Machine[] {
  const machines = new Map<string, Machine>();
  for (const { pools: list } of seen) {
    for (const pool of list) {
      for (const worker of pool.workers) {
        const { id, name, arch, connected, last_seen_ms, software } = worker;
        const known = machines.get(id)?.work;
        // Whoever is told the pool's kind administers the platform, and has the whole worker in every answer.
        // Nobody else learns what is free: theirs leaves out only their own jobs, and room may not be there.
        const work = pool.kind ? worker : { ...(known ? together(known, worker, pool.share === true) : worker), free: undefined };
        machines.set(id, { id, name, arch, connected, last_seen_ms, software, pool: pool.name, poolKind: pool.kind ?? null, work, host: null });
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

/** "9 of 24 cores are busy" for whoever sees every organization's jobs, "your jobs use 9 of 24 cores" for everybody else: the rest may be in use, which nobody tells them. */
export function coresOf({ busy_millis, all_millis }: WorkersCount, all: boolean): string {
  const [busy, whole] = [busy_millis, all_millis].map((millis) => Math.round(millis / 1000).toLocaleString("en"));
  return all ? `${busy} of ${whole} cores are busy` : `your jobs use ${busy} of ${whole} cores`;
}
