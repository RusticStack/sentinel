import type { Job } from "@/api/types.ts";
import { cellLabels, togetherAs } from "../../components/time/rows.ts";
import { isFailure } from "../../lib/states.ts";
import { cellOf, MATRIX } from "./failures.ts";

export interface Entry {
  job: Job;
  /** Within a matrix only what tells its cells apart. */
  label: string;
}

export type Item = { kind: "job"; key: string; entry: Entry } | { kind: "matrix"; key: string; name: string; state: string; failed: number; cells: Entry[] };

const failedFirst = <T>(items: T[], failed: (item: T) => boolean) => [...items.filter(failed), ...items.filter((item) => !failed(item))];

/** The jobs of a run in a list: what failed comes first, and otherwise the order is that of the pipeline. */
export function columnOf(jobs: Job[]): Item[] {
  const matrices = new Map<string, Job[]>();
  for (const job of jobs) {
    const { group, values } = cellOf(job.name);
    if (values !== null) matrices.set(group, [...(matrices.get(group) ?? []), job]);
  }
  const items: Item[] = [];
  const done = new Set<string>();
  for (const job of jobs) {
    const { group: name, values } = cellOf(job.name);
    const all = values === null ? [] : matrices.get(name)!;
    if (all.length < MATRIX) items.push({ kind: "job", key: job.id, entry: { job, label: job.name } });
    else if (!done.has(name)) {
      done.add(name);
      const labels = cellLabels(all.map((each) => each.name));
      const cells = failedFirst(all.map((each, i) => ({ job: each, label: labels[i]! })), (cell) => isFailure(cell.job.state));
      items.push({ kind: "matrix", key: `matrix/${name}`, name, state: togetherAs(all), failed: all.filter(({ state }) => isFailure(state)).length, cells });
    }
  }
  return failedFirst(items, (item) => (item.kind === "job" ? isFailure(item.entry.job.state) : item.failed > 0));
}
