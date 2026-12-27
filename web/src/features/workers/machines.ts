import type { Host, Hosts, Pools } from "@/api/administration.ts";
import type { Worker, Workers } from "@/api/work.ts";
import { bytes } from "../../lib/format.ts";
import { inWords } from "../../lib/in-words.ts";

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
const STANDINGS = ["offline", "unfit", "removing", "draining", "ready"] as const;
export type Standing = (typeof STANDINGS)[number];

export function standingOf({ connected, work, host }: Machine): Standing {
  if (host?.uninstall_requested_ms) return "removing";
  if (!connected) return "offline";
  if (host && !host.ready) return "unfit";
  return work?.draining ? "draining" : "ready";
}

export const byNeed = (a: Machine, b: Machine) => STANDINGS.indexOf(standingOf(a)) - STANDINGS.indexOf(standingOf(b)) || Number(b.host?.outdated ?? false) - Number(a.host?.outdated ?? false) || a.name.localeCompare(b.name, "en", { numeric: true });

/** The number alone: "0.2.0" of "sentinel 0.2.0". */
export const versionOf = ({ software }: Machine) => software?.replace(/^sentinel\s+/, "") ?? null;

/** Whether its jobs may use the network. The label is what pipelines ask for. Null where only the platform's record is there, which has no labels. */
export const hasNetwork = ({ work }: Machine): boolean | null => (work ? work.labels.includes("egress") : null);

export const isWorking = (machine: Machine) => machine.connected && standingOf(machine) !== "unfit";

/**
 * The page in one sentence: what is missing, how much is in use, and what finds no place. `stuck`: jobs that no worker
 * can run. `all`: every organization's jobs are in it; otherwise the rest of a machine may be in use, which nobody says.
 */
export function sentenceOf(machines: Machine[], stuck: number, all: boolean): string {
  const connected = machines.filter(({ connected }) => connected);
  if (!connected.length) return machines.length ? `${machines.length === 1 ? "The only worker is" : `All ${machines.length} workers are`} offline, so nothing can run` : "No worker is connected, so nothing can run";
  const working = connected.filter(isWorking);
  const sums = working.map((machine) => loadOf(machine).cpu ?? [0, 0]);
  const [busy, whole] = [0, 1].map((i) => Math.round(sums.reduce((sum, pair) => sum + pair[i]!, 0) / 1000));
  const parts = [all ? `${busy!.toLocaleString("en")} of ${whole!.toLocaleString("en")} cores are busy` : `your jobs use ${busy!.toLocaleString("en")} of ${whole!.toLocaleString("en")} cores`];
  const offline = machines.length - connected.length;
  const unfit = connected.length - working.length;
  if (offline) parts.push(`${inWords(offline)} ${offline === 1 ? "worker is" : "workers are"} offline`);
  if (unfit) parts.push(`${inWords(unfit)} cannot run jobs`);
  if (stuck) parts.push(`${inWords(stuck)} ${stuck === 1 ? "job has" : "jobs have"} nowhere to run`);
  return parts.length > 2 ? `${parts.slice(0, -1).join(", ")} and ${parts.at(-1)}` : parts.join(", ");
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

/** "24 of 64 GiB", and both units where they differ. */
export function shareOf([part, all]: [number, number]): string {
  const [some, whole] = [bytes(part), bytes(all)];
  const unit = whole.slice(whole.indexOf(" "));
  return `${some.endsWith(unit) ? some.slice(0, -unit.length) : some} of ${whole}`;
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
