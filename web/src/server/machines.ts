import "server-only";
import type { Hosts, Pools } from "@/api/administration";
import type { Fault } from "@/api/loaded";
import type { Workers } from "@/api/work";
import { type Machine, merge } from "@/features/workers/machines";
import { read, session } from "./controller";

export interface Machines {
  machines: Machine[];
  /** What could not be read: without it the list may be missing workers. */
  failed: { what: string; fault: Fault }[];
  /** Pools the reader may use that have no worker. */
  empty: string[];
  /** What upgrades an outdated machine, run on it. */
  upgrade: string | null;
}

/** The workers of `organizations` and, for a platform administrator who did not narrow the page, every other one. */
export async function machinesOf(organizations: string[], everything: boolean): Promise<Machines> {
  const current = await session();
  const platform = everything && current.ok && current.value.me.super_admin;
  const [seen, hosts, pools] = await Promise.all([
    Promise.all(organizations.map(async (slug) => ({ slug, found: await read<Workers>(`/api/v1/workers?tenant=${encodeURIComponent(slug)}`) }))),
    platform ? read<Hosts>("/api/v1/admin/workers") : null,
    platform ? read<Pools>("/api/v1/admin/pools") : null,
  ]);
  const failed = seen.flatMap(({ slug, found }) => (found.ok ? [] : [{ what: `the workers of ${slug}`, fault: found.error }]));
  if (hosts && !hosts.ok) failed.push({ what: "the platform's record of its workers", fault: hosts.error });
  const lists = seen.flatMap(({ found }) => (found.ok ? [found.value] : []));
  const machines = merge(lists, hosts?.ok ? hosts.value : null, pools?.ok ? pools.value : null);
  const used = new Set(machines.map(({ pool }) => pool));
  const named = [...lists.flatMap((list) => list.pools), ...(pools?.ok ? pools.value.pools : [])].filter(({ active }) => active).map(({ name }) => name);
  const upgrade = hosts?.ok ? hosts.value.upgrade_command : null;
  return { machines, failed, upgrade, empty: [...new Set(named)].filter((name) => !used.has(name)).sort() };
}
