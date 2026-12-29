"use client";
import { get } from "@/api/browser";
import type { Repositories, RepositoriesBrief, Tenants } from "@/api/types";

export interface Known {
  id: string;
  /** `organization/repository`. */
  name: string;
  state: string | null;
}

const KEPT_MS = 60_000;
/** Pages of 100 per organization. */
const PAGES = 20;
let kept: { at: number; list: Promise<Known[]> } | null = null;

/** Every repository of the reader, the ones with the newest runs first. Asked once a minute at most. */
export function knownRepositories(): Promise<Known[]> {
  if (!kept || Date.now() - kept.at > KEPT_MS) kept = { at: Date.now(), list: ask() };
  return kept.list;
}

async function ask(): Promise<Known[]> {
  const [summary, tenants] = await Promise.all([get<RepositoriesBrief>("/api/v1/repositories/summary?brief=true&limit=500"), get<Tenants>("/api/v1/tenants")]);
  const recent = summary.ok ? summary.value.repositories.map(({ id, repository, state }) => ({ id, name: `${repository.tenant}/${repository.name}`, state })) : [];
  if (summary.ok && summary.value.total <= recent.length) return recent;
  const names = await Promise.all(
    (tenants.ok ? tenants.value.tenants : []).map(async ({ slug }) => {
      const all: Known[] = [];
      let after: string | null = null;
      for (let page = 0; page < PAGES; page++) {
        const answer: Awaited<ReturnType<typeof get<Repositories>>> = await get<Repositories>(`/api/v1/tenants/${encodeURIComponent(slug)}/repos${after ? `?after=${after}` : ""}`);
        if (!answer.ok) break;
        all.push(...answer.value.repos.map(({ id, name }) => ({ id, name: `${slug}/${name}`, state: null })));
        after = answer.value.next;
        if (!after) break;
      }
      return all;
    }),
  );
  const known = new Set(recent.map(({ id }) => id));
  return [...recent, ...names.flat().filter(({ id }) => !known.has(id)).sort((a, b) => (a.name < b.name ? -1 : 1))];
}
