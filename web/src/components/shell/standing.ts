import type { WorkersCount } from "@/api/aggregate";
import type { Loaded } from "@/api/loaded";
import type { Topic } from "@/api/live";
import type { Place } from "@/api/types";
import { judgedBranch } from "@/lib/states";
import { isStuck } from "@/features/queue/stuck";

/** What the sidebar says about the reader's work. Null: it could not be read, or is not known, and is left out. */
export interface Standing {
  /** Jobs that waiting will not start. */
  stuck: number | null;
  offline: number | null;
  repositories: { id: string; name: string; full: string; /** The one that `state` is of. */ branch: string | null; state: string | null }[];
}

export interface Chosen {
  one: string | null;
  slugs: string[];
  platform: boolean;
}

/** `/aggregate/shell`: the parts that were asked for. */
export interface ShellParts {
  /** Waiting jobs by the code of their reason. */
  waiting?: Loaded<Record<string, number>>;
  capacity?: Loaded<WorkersCount>;
  repositories?: Loaded<{ repositories: { id: string; repository: Place; branch: string | null; state: string | null; instead: { branch: string; state: string } | null }[] }>;
}

export const TOPICS: readonly Topic[] = ["queue", "workers", "repositories"];

/** Only the runs and repositories of one organization, when the reader chose one of several. */
export const inScope = (path: string, one: string | null) => (one ? `${path}${path.includes("?") ? "&" : "?"}tenant=${encodeURIComponent(one)}` : path);

export function shellPath(of: readonly Topic[], { one, slugs, platform }: Chosen): string {
  const query = new URLSearchParams({ of: of.join(",") });
  if (one) query.set("tenant", one);
  if (platform) query.set("platform", "1");
  for (const slug of slugs) query.append("org", slug);
  return `/aggregate/shell?${query}`;
}

/** What newer parts say, and what the older ones said of the rest. A part that failed leaves what is known. */
export function newerOf(old: ShellParts, parts: ShellParts): ShellParts {
  return { ...old, ...Object.fromEntries(Object.entries(parts).filter(([name, part]) => part.ok || !old[name as keyof ShellParts])) };
}

export function standingOf({ waiting, capacity, repositories }: ShellParts): Standing {
  const all = repositories?.ok ? repositories.value.repositories : [];
  const names = all.map(({ repository }) => repository.name);
  const machines = capacity?.ok ? capacity.value : null;
  return {
    stuck: waiting?.ok ? Object.entries(waiting.value).reduce((sum, [code, jobs]) => sum + (isStuck(code) ? jobs : 0), 0) : null,
    offline: machines && machines.offline,
    repositories: all.map(({ id, repository: { tenant, name }, branch, state, instead }) => ({
      id,
      // The organization only where two of them have a repository of this name.
      name: names.filter((other) => other === name).length > 1 ? `${tenant}/${name}` : name,
      full: `${tenant}/${name}`,
      branch: judgedBranch({ branch, instead }),
      state,
    })),
  };
}
