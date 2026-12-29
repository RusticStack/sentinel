import "server-only";
import type { Hosts, Pools } from "@/api/administration";
import { type About, type Work, workPath } from "@/api/aggregate";
import type { Loaded } from "@/api/loaded";
import { FEW, FLEET_PARTS, type Fleet, fleetOf, MOST_READ, type Ran, type RanAnswer, ranOf, ranPath } from "@/features/workers/fleet";
import { read, readAggregate, required, session } from "./controller";
import { scope } from "./scope";

/**
 * What the reader's workers are and what waits for them. A platform administrator sees every worker, whichever organization
 * is chosen: the answers count everybody's jobs for them, which would be wrong under the name of one.
 */
export async function readFleet(everywhere = false): Promise<Loaded<{ fleet: Fleet; about: About; platform: boolean; at: number }>> {
  const [{ all: tenants, chosen, narrow }, current] = await Promise.all([scope(), session()]);
  const platform = current.ok && current.value.me.super_admin;
  const about: About = everywhere || platform ? { one: null, slugs: tenants.map(({ slug }) => slug), platform } : { one: narrow, slugs: chosen };
  const at = Date.now();
  const [work, hosts, pools] = await Promise.all([
    about.slugs.length || platform ? readAggregate<Work>(workPath(FLEET_PARTS, about)).then(required) : null,
    platform ? read<Hosts>("/api/v1/admin/workers") : null,
    platform ? read<Pools>("/api/v1/admin/pools") : null,
  ]);
  if (work && !work.ok) return work;
  return { ok: true, value: { fleet: fleetOf(work?.value ?? {}, hosts, pools, at), about, platform, at } };
}

const NOTHING: Ran = { past: {}, jobs: {}, paces: {} };

/** What they ran of late. Without it the machines are still there. */
export async function readRan({ about, platform }: { about: About; platform: boolean }, ids: string[], full = ids.length <= FEW): Promise<Ran> {
  if (!ids.length) return NOTHING;
  const answer = await readAggregate<RanAnswer>(ranPath(ids.slice(0, MOST_READ)));
  return answer.ok ? ranOf(answer.value, full, platform ? null : about.slugs) : NOTHING;
}
