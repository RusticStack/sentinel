import "server-only";
import { cookies } from "next/headers";
import { cache } from "react";
import type { Tenant } from "@/api/types";
import { EVERY, SCOPE_COOKIE } from "@/components/shell/cookies";
import { session } from "./controller";

export interface Scope {
  /** Every organization of the reader. */
  all: Tenant[];
  /** The one the pages about work are about; null for all of them. */
  one: string | null;
  /** `one`, where the reader has others too: a read of everything has to be narrowed to it. */
  narrow: string | null;
  /** The slugs to read. */
  chosen: string[];
}

/**
 * What the reader chose in the sidebar of this browser. Without a choice, or with one that is no longer theirs, it is one
 * organization and never all: who looks over their shoulder must not learn of the others.
 */
export const scope = cache(async (): Promise<Scope> => {
  const [current, jar] = await Promise.all([session(), cookies()]);
  const all = current.ok ? current.value.tenants : [];
  const wanted = jar.get(SCOPE_COOKIE)?.value;
  const first = all.find(({ slug }) => slug === wanted) ?? all.find(({ kind }) => kind === "personal") ?? all[0];
  const one = all.length > 1 && wanted === EVERY ? null : (first?.slug ?? null);
  return { all, one, narrow: all.length > 1 ? one : null, chosen: one ? [one] : all.map(({ slug }) => slug) };
});
