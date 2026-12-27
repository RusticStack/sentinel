import "server-only";
import type { Hosts, Pools } from "@/api/administration";
import { type About, type Work, workPath } from "@/api/aggregate";
import type { Loaded } from "@/api/loaded";
import { FEW, FLEET_PARTS, type Fleet, fleetOf, MOST_READ, type Ran, type RanAnswer, ranOf, ranPath } from "@/features/workers/fleet";
import { read, readAggregate, required, session } from "./controller";
import { scope } from "./scope";

/** What the reader's workers are and what waits for them. A platform administrator who chose no organization sees every worker. */
export async function readFleet(everywhere = false): Promise<Loaded<{ fleet: Fleet; about: About; platform: boolean; all: boolean; at: number }>> {
  const [{ all: tenants, chosen, narrow }, current] = await Promise.all([scope(), session()]);
  const platform = current.ok && current.value.me.super_admin;
  const about: About = everywhere ? { one: null, slugs: tenants.map(({ slug }) => slug) } : { one: narrow, slugs: chosen };
  const all = platform && !about.one;
  const at = Date.now();
  const [work, hosts, pools] = await Promise.all([
    about.slugs.length ? readAggregate<Work>(workPath(FLEET_PARTS, about)).then(required) : null,
    all ? read<Hosts>("/api/v1/admin/workers") : null,
    all ? read<Pools>("/api/v1/admin/pools") : null,
  ]);
  if (work && !work.ok) return work;
  return { ok: true, value: { fleet: fleetOf(work?.value ?? {}, hosts, pools, at), about, platform, all, at } };
}

const NOTHING: Ran = { past: {}, jobs: {}, paces: {} };

/** What they ran of late. Without it the machines are still there. */
export async function readRan(ids: string[], full = ids.length <= FEW): Promise<Ran> {
  if (!ids.length) return NOTHING;
  const answer = await readAggregate<RanAnswer>(ranPath(ids.slice(0, MOST_READ)));
  return answer.ok ? ranOf(answer.value, full) : NOTHING;
}
