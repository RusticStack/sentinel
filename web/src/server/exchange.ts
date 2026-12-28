import "server-only";
import { cache } from "react";
import type { Loaded } from "@/api/loaded";
import type { RepositorySync, Sync } from "@/api/work";
import type { Reported } from "@/features/organization/repository-table";
import { count, duration } from "@/lib/format";
import { read } from "./controller";
import { tenantPath } from "./organizations";

/** From here on a result or an event that waits is worth a look; most take seconds. */
const LATE_MS = 60_000;
/** Pages of 100 repositories whose exchange with GitHub is read. */
const SYNC_PAGES = 5;

/** What waits between Sentinel and GitHub, by repository; null when it could not be read. */
export const syncOf = cache(async (slug: string): Promise<{ now: number; of: Map<string, RepositorySync>; refusals: NonNullable<Sync["refusals"]> } | null> => {
  const of = new Map<string, RepositorySync>();
  const refusals: NonNullable<Sync["refusals"]> = [];
  let after: string | null = null;
  let now = 0;
  for (let i = 0; i < SYNC_PAGES; i++) {
    const page: Loaded<Sync> = await read<Sync>(`${tenantPath(slug)}/sync?limit=100${after ? `&after=${after}` : ""}`);
    if (!page.ok) return null;
    now = page.value.now_ms;
    for (const each of page.value.repos) of.set(each.name, each);
    refusals.push(...(page.value.refusals ?? []));
    after = page.value.next;
    if (!after) break;
  }
  return { now, of, refusals };
});

export function reported({ pending, oldest_pending_ms, open_deliveries, oldest_delivery_ms, refused, last_published_ms }: RepositorySync, now: number): Reported {
  const oldest = Math.min(oldest_pending_ms ?? now, oldest_delivery_ms ?? now);
  const waiting = [pending ? count(pending, "result") : "", open_deliveries ? count(open_deliveries, "event") : ""].filter(Boolean).join(" and ");
  const since = now - oldest;
  return {
    late: since > LATE_MS,
    waiting: waiting && `${waiting} waiting${since >= 1000 ? ` for ${duration(since)}` : ""}`,
    refused,
    published_ms: last_published_ms,
  };
}
