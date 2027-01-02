import type { Care, Work } from "@/api/aggregate.ts";
import type { Loaded } from "@/api/loaded.ts";
import type { Cause } from "@/components/shell/changes";
import type { Approvals, Place, RepositorySummary, RunSummary, Unstarted } from "@/api/types.ts";
import type { QueuedJob } from "@/api/work.ts";
import { isStuck } from "../queue/stuck.ts";
import { differs } from "../runs/compare.ts";
import { branchOf, placeOf } from "../runs/names.ts";
import { type Machine, merge, standingOf } from "../workers/machines.ts";
import { capital, inWords } from "../../lib/in-words.ts";
import { isFailure, judgedBranch } from "../../lib/states.ts";

/** What the page reads again when something of a topic changed. */
export const PARTS: Record<Cause, (keyof Work)[]> = {
  runs: ["active", "pending", "failed", "mine", "approvals", "day"],
  queue: ["queue"],
  workers: ["workers"],
  repositories: ["repositories"],
  // No change of these is told.
  shown: ["care", "hosts", "updates"],
};
export const CAUSES = Object.keys(PARTS) as Cause[];

export type Need =
  | { kind: "approval"; key: string; of: Approvals["approvals"][number] }
  | { kind: "failed"; key: string; /** Null when only the state of its branch is known. */ run: RunSummary | null; repository: Place; branch: string | null; state: string; /** Of the run that decides, with how it began. */ by: RepositorySummary["by"]; own: boolean }
  | { kind: "stuck"; key: string; run: string; /** Null when the run is not among those in hand. */ known: RunSummary | null; jobs: { name: string; text: string }[]; age_ms: number }
  | { kind: "offline"; key: string; machines: Machine[] }
  | { kind: "outdated"; key: string; count: number }
  | { kind: "release"; key: string; version: string; able: boolean; failed: boolean }
  | { kind: "storage"; key: string; organization: string; care: Care }
  | { kind: "refused"; key: string; organization: string; count: number }
  | { kind: "unstarted"; key: string; of: RepositorySummary; came: Unstarted }
  | { kind: "slower"; key: string; of: RepositorySummary };

const valueOf = <T>(part: Loaded<T> | undefined): T | null => (part?.ok ? part.value : null);
export const queueOf = ({ queue = [] }: Work): QueuedJob[] => queue.flatMap((answer) => (answer.ok ? answer.value.jobs : []));
export const machinesOf = ({ workers = [] }: Work): Machine[] => merge(workers.flatMap((answer) => (answer.ok ? [answer.value] : [])), null, null);
const pagesOf = (pages: (Loaded<{ runs: RunSummary[] }> | undefined)[]) => pages.flatMap((page) => valueOf(page)?.runs ?? []);

/** What somebody has to do something about, the most pressing first. */
export function needsOf(work: Work): Need[] {
  const needs: Need[] = (valueOf(work.approvals)?.approvals ?? []).map((of) => ({ kind: "approval", key: `approval ${of.job.id}`, of }));
  const mine = pagesOf([work.mine]);
  const failed = pagesOf(work.failed ?? []).sort((a, b) => b.created_ms - a.created_ms);
  const under = pagesOf([work.active, work.pending]);
  const line = (run: RunSummary) => `${placeOf(run)} ${run.pr ?? branchOf(run)} ${run.pipeline}`;
  const add = (run: RunSummary, own: boolean) => {
    if (!needs.some(({ key }) => key === run.id)) needs.push({ kind: "failed", key: run.id, run, repository: run.repository, branch: branchOf(run), state: run.state, by: null, own });
  };

  // Of each of the reader's branches only the newest run counts, and one that goes on has no verdict yet.
  const newest = new Map<string, RunSummary>();
  for (const run of [...mine].sort((a, b) => b.created_ms - a.created_ms)) if (!newest.has(line(run))) newest.set(line(run), run);
  for (const [is, run] of newest) if (isFailure(run.state) && !under.some((each) => line(each) === is)) add(run, true);

  const repositories = valueOf(work.repositories)?.repositories ?? [];
  for (const of of repositories) {
    const { id, repository, state, by } = of;
    if (!state || !isFailure(state)) continue;
    const run = [...failed, ...mine].find((each) => each.id === by?.run);
    if (run) add(run, false);
    else needs.push({ kind: "failed", key: id, run: null, repository, branch: judgedBranch(of), state, by, own: false });
  }

  for (const of of repositories) if (of.unstarted) needs.push({ kind: "unstarted", key: `unstarted ${of.id}`, of, came: of.unstarted });

  const stuck = new Map<string, Extract<Need, { kind: "stuck" }>>();
  for (const { run, name, age_ms, reason } of queueOf(work)) {
    if (!isStuck(reason.code)) continue;
    const need = stuck.get(run) ?? { kind: "stuck", key: `stuck ${run}`, run, known: under.find(({ id }) => id === run) ?? null, jobs: [], age_ms };
    need.jobs.push({ name, text: reason.text });
    need.age_ms = Math.max(need.age_ms, age_ms);
    stuck.set(run, need);
  }
  needs.push(...[...stuck.values()].sort((a, b) => b.age_ms - a.age_ms));

  // Only who can put it right is told: the page asks for `care` where that is so.
  if (work.care?.length || work.hosts) {
    const offline = machinesOf(work).filter((machine) => standingOf(machine) === "offline");
    if (offline.length) needs.push({ kind: "offline", key: "offline", machines: offline });
  }
  const outdated = valueOf(work.hosts)?.outdated;
  if (outdated) needs.push({ kind: "outdated", key: "outdated", count: outdated });
  const { newer, able = false, failed: broken } = valueOf(work.updates) ?? {};
  if (broken) needs.push({ kind: "release", key: "release failed", version: broken, able, failed: true });
  if (newer) needs.push({ kind: "release", key: "release", version: newer, able, failed: false });
  for (const answer of work.care ?? []) {
    if (!answer.ok) continue;
    const { organization, value: care } = answer;
    if (care.storage !== "ok") needs.push({ kind: "storage", key: `storage ${organization}`, organization, care });
    if (care.refused) needs.push({ kind: "refused", key: `refused ${organization}`, organization, count: care.refused });
  }
  for (const of of repositories) if (isSlower(of)) needs.push({ kind: "slower", key: `slower ${of.id}`, of });
  return needs;
}

/** Slower than the week before by more than anybody would call the same. */
export const isSlower = ({ usual_ms, change_ms }: RepositorySummary) => change_ms !== null && change_ms > 0 && usual_ms !== null && differs(usual_ms, usual_ms - change_ms) !== null;

/** The first few, with one of every kind among them: five red branches do not hide that nothing can run. */
export function firstOf(needs: Need[], most: number): Need[] {
  if (needs.length <= most) return needs;
  const firsts = needs.filter((need, i) => needs.findIndex(({ kind }) => kind === need.kind) === i).slice(0, most);
  const rest = needs.filter((need) => !firsts.includes(need)).slice(0, most - firsts.length);
  return needs.filter((need) => firsts.includes(need) || rest.includes(need));
}

/** Failing repositories behind the last one in hand. Those that fail come first, so none is behind one that does not. */
export function unseenOf(work: Work): number {
  const { repositories = [], standing } = valueOf(work.repositories) ?? {};
  return Math.max(0, (standing?.failing ?? 0) - repositories.filter(({ state }) => state && isFailure(state)).length);
}

/** The page in one sentence. `unseen`: what failed and is not among the needs. */
export function sentenceOf(needs: Need[], running: { count: number; more: boolean } | null, unread: boolean, unseen = 0): string {
  const failed = needs.filter(({ kind }) => kind === "failed").length + unseen;
  const stuck = needs.filter((need) => need.kind === "stuck");
  const waiting = stuck.reduce((sum, { jobs }) => sum + jobs.length, 0);
  const asking = needs.filter(({ kind }) => kind === "approval").length;
  const [came, tried] = [false, true].map((again) => needs.filter((need) => need.kind === "unstarted" && (need.came.next_attempt_ms !== null) === again).length) as [number, number];
  const others = needs.length + unseen - failed - stuck.length - came - tried - asking;
  const said = [
    asking && `${inWords(asking)} ${asking === 1 ? "job waits" : "jobs wait"} for your approval`,
    failed && `${inWords(failed)} ${failed === 1 ? "run" : "runs"} failed`,
    waiting && `${inWords(waiting)} ${waiting === 1 ? "job has" : "jobs have"} nowhere to run`,
    came && `${inWords(came)} ${came === 1 ? "push" : "pushes"} started no run`,
    tried && `${inWords(tried)} ${tried === 1 ? "push waits" : "pushes wait"} to be tried again`,
    !asking && !failed && !waiting && !came && !tried && others && `${inWords(others)} ${others === 1 ? "thing needs" : "things need"} a look`,
  ].filter((part) => typeof part === "string");
  if (unread) said.push("not everything could be read");
  else if (!said.length) said.push("nothing needs you");
  if (running?.count) said.push(`${running.more ? `more than ${running.count}` : inWords(running.count)} ${running.count === 1 ? "run is" : "runs are"} in progress`);
  return capital(said.join(", "));
}
