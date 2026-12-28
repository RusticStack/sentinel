import type { WorkersCount } from "@/api/aggregate";
import type { Loaded } from "@/api/loaded";
import type { Topic } from "@/api/live";
import { isStuck } from "@/features/queue/stuck";

/** What the sidebar says about the reader's work. Null: it could not be read, or is not known, and is left out. */
export interface Standing {
  running: { count: number; more: boolean } | null;
  /** Jobs that waiting will not start. */
  stuck: number | null;
  offline: number | null;
  /** Of the workers that can run jobs. */
  cores: { busy: number; all: number } | null;
  repositories: { name: string; full: string; branch: string | null; state: string | null; usual_ms: number | null }[];
  /** There are repositories beside these. */
  more: boolean;
}

export interface Chosen {
  one: string | null;
  slugs: string[];
  platform: boolean;
}

/** `/aggregate/shell`: the parts that were asked for. */
export interface ShellParts {
  running?: Loaded<{ count: number; more: boolean }>;
  /** Waiting jobs by the code of their reason. */
  waiting?: Loaded<Record<string, number>>;
  capacity?: Loaded<WorkersCount>;
  repositories?: Loaded<{ repositories: { repository: { tenant: string; name: string }; branch: string | null; state: string | null; usual_ms: number | null }[]; total: number }>;
}

export const TOPICS: readonly Topic[] = ["runs", "queue", "workers", "repositories"];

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

export function standingOf({ running, waiting, capacity, repositories }: ShellParts): Standing {
  const all = repositories?.ok ? repositories.value.repositories : [];
  const names = all.map(({ repository }) => repository.name);
  const machines = capacity?.ok ? capacity.value : null;
  return {
    running: running?.ok ? running.value : null,
    stuck: waiting?.ok ? Object.entries(waiting.value).reduce((sum, [code, jobs]) => sum + (isStuck(code) ? jobs : 0), 0) : null,
    offline: machines && machines.offline,
    cores: machines?.all_millis ? { busy: Math.round(machines.busy_millis / 1000), all: Math.round(machines.all_millis / 1000) } : null,
    repositories: all.map(({ repository: { tenant, name }, branch, state, usual_ms }) => ({
      // The organization only where two of them have a repository of this name.
      name: names.filter((other) => other === name).length > 1 ? `${tenant}/${name}` : name,
      full: `${tenant}/${name}`,
      branch,
      state,
      usual_ms,
    })),
    more: Boolean(repositories?.ok && repositories.value.total > all.length),
  };
}
