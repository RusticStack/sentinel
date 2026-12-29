import { get } from "@/api/browser";
import type { RunPage, RunSummary } from "@/api/types";
import { StateGlyph } from "@/components/state";
import { eventName } from "@/features/runs/names";
import { refName } from "@/lib/format";
import type { RunsFilter } from "@/lib/routes";
import type { Choice } from "./filter-list";
import { knownRepositories } from "./repositories";
import { STATUS } from "./status";

/** The controller lists neither branches nor pipelines nor authors, so what is offered comes from the newest runs. */
const LOOKED_AT = 200;
const EVENTS = ["push", "pull_request", "merge_group", "tag", "delete", "schedule", "manual", "poll"];

export const statuses = (): Choice[] => Object.entries(STATUS).map(([value, label]) => ({ value, label, mark: <StateGlyph state={value} /> }));
export const events = (): Choice[] => EVENTS.map((value) => ({ value, label: eventName(value) }));
export const repositories = async (): Promise<Choice[]> => (await knownRepositories()).map(({ name, state }) => ({ value: name, label: name, mark: state ? <StateGlyph state={state} /> : null }));

const OF = {
  branch: ({ ref }: RunSummary) => (ref?.startsWith("refs/heads/") ? refName(ref) : null),
  pipeline: ({ pipeline }: RunSummary) => pipeline,
  author: ({ author }: RunSummary) => author,
};

/** What the newest runs have of it, each once. */
export async function seen(what: keyof typeof OF, { repository }: RunsFilter, narrow: string | null): Promise<Choice[]> {
  const query = new URLSearchParams({ limit: String(LOOKED_AT) });
  if (repository) query.set("repository", repository);
  else if (narrow) query.set("tenant", narrow);
  const answer = await get<RunPage>(`/api/v1/runs?${query}`);
  const all = answer.ok ? answer.value.runs.map(OF[what]) : [];
  return [...new Set(all)].filter((value): value is string => Boolean(value)).map((value) => ({ value, label: value }));
}
