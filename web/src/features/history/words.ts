import type { Comparison, FlakyTests } from "@/api/work.ts";
import type { RepositorySummary, RunSummary } from "@/api/types.ts";
import { count, duration, utc } from "../../lib/format.ts";
import { inWords } from "../../lib/in-words.ts";
import { differs } from "../runs/compare.ts";
import { listed } from "../runs/names.ts";
import { type JobSpeed, judgedOf, levelOf, type Point, type Standing, type Trouble, type Turn, type Waits } from "./measure.ts";

/** What each of the history pages says on top: the answer to its question. */

/** "14 Dec", in UTC, as the server and every browser write it. */
export const dateOf = (ms: number) => utc(ms).replace(/ \d{4},.*$/, "");
const byWords = (by: number) => `${duration(Math.abs(by))} ${by > 0 ? "longer" : "shorter"}`;

/** From here on "as long as before" is a finding and not a lack of runs. */
const ENOUGH = 20;

/** Is it getting slower? */
export function speedSentence(what: string, points: Point[], turn: Turn | null): string {
  const level = levelOf(points, turn);
  if (level === null) return `${what} has not passed in these runs`;
  const takes = `${what} takes ${duration(level)}`;
  if (turn) return `${takes}, ${byWords(turn.by)} since ${dateOf(turn.at.run.created_ms)}`;
  return points.length >= ENOUGH ? `${takes}, as long as before` : takes;
}

/** "test got 47 s longer and lint 12 s shorter". Null when no job turned. */
export function turnedWords(jobs: JobSpeed[]): string | null {
  const turned = jobs.flatMap(({ name, turn }) => (turn ? [{ name, by: turn.by }] : [])).sort((a, b) => Math.abs(b.by) - Math.abs(a.by));
  return turned.length ? listed(turned.map(({ name, by }, i) => `${name}${i ? " " : " got "}${byWords(by)}`)) : null;
}

/** Which repositories got slower? */
export function repositoriesSentence(all: RepositorySummary[], total: number, slower: RepositorySummary[]): string {
  if (!all.some(({ usual_ms }) => usual_ms !== null)) return "No repository has run often enough to compare yet";
  if (total === 1) return slower.length ? "The only repository is slower than the week before" : "The only repository is as fast as the week before";
  if (!slower.length) return `None of ${total} repositories is slower than the week before`;
  return `${inWords(slower.length)} of ${total} repositories ${slower.length === 1 ? "is" : "are"} slower than the week before: ${listed(slower.map(({ repository }) => repository.name))}`;
}

/** What fails most often? */
export function failuresSentence(runs: RunSummary[], troubles: Trouble[]): string {
  const judged = judgedOf(runs).length;
  if (!judged) return "No run has ended yet";
  const failed = runs.filter(({ state }) => ["failed", "timed_out", "infra_failed"].includes(state)).length;
  if (!failed) return judged === 1 ? (runs.some(({ state }) => state === "passed") ? "The only run that ended has passed" : "The only run that ended has an allowed failure") : `None of the last ${count(judged, "run")} failed`;
  const jobs = new Map<string, number>();
  for (const { job, runs: own } of troubles) jobs.set(job, (jobs.get(job) ?? 0) + own.length);
  const [most, next] = [...jobs].sort((a, b) => b[1] - a[1]);
  const often = most && (!next || most[1] > next[1]) && failed > 1 ? (jobs.size > 1 ? `, most often in ${most[0]}` : `, always in ${most[0]}`) : "";
  return `${failed} of the last ${count(judged, "run")} failed${often}`;
}

export function standingWords(standing: Standing): { text: string; /** Somebody has to do something about it. */ open: boolean } {
  switch (standing.is) {
    case "failing":
      return { text: standing.before ? `Fails on ${standing.branch} since` : `Fails on ${standing.branch} in all of these runs, or since`, open: true };
    case "over":
      return { text: `Passes on ${standing.branch} again since`, open: false };
    case "returning":
      return { text: `Comes and goes on ${standing.branch}, ${standing.times} times`, open: true };
    case "proposed": {
      const { pulls } = standing;
      return { text: pulls.length ? `Only in ${pulls.length === 1 ? "pull request" : "pull requests"} ${pulls.length > 3 ? `${pulls.slice(0, 3).map((n) => `#${n}`).join(", ")} and ${pulls.length - 3} more` : listed(pulls.map((n) => `#${n}`))}` : "On no branch that is known", open: false };
    }
  }
}

/** How long do jobs wait? */
export function waitsSentence(repo: string, { median, within, count: jobs }: Waits): string {
  if (median === null) return `No job of ${repo} has started yet`;
  const middle = median < 1000 ? "less than a second" : duration(median);
  if (jobs < ENOUGH) return `Jobs of ${repo} wait ${middle} for a worker`;
  return within! < 10_000 ? `Jobs of ${repo} hardly wait: 19 of 20 start within ${duration(Math.max(1000, within!))}` : `Jobs of ${repo} wait ${middle} for a worker, one in 20 longer than ${duration(within!)}`;
}

/** Which test is flaky? */
export function flakySentence({ tests, window }: FlakyTests, most: number): string {
  const days = window.days === 1 ? "the last day" : `${window.days} days`;
  if (!tests.length) return `No flaky test in ${days}`;
  return `${tests.length >= most ? `At least ${tests.length}` : tests.length} flaky ${tests.length === 1 ? "test" : "tests"} in ${days}`;
}

export function comparisonSentence({ job, base, head }: Comparison): string {
  const [before, after] = [base.total_ns, head.total_ns].map((ns) => (ns === undefined ? null : ns / 1e6));
  if (!base.present || !head.present || before === null || after === null) return `Two attempts of ${job}, of which not both have ended`;
  const by = differs(after!, before!);
  return by === null ? `${job} took ${duration(after!)}, about as long as before` : `${job} took ${duration(after!)}, ${byWords(by)} than before`;
}
