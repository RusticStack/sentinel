/** The logs of all jobs of a run as one text, for whoever attaches them to an issue or searches them with their own tools. */
import type { Loaded } from "../../api/loaded.ts";
import type { AttemptSteps, Job, LogPage, Run } from "../../api/types.ts";
import { clock } from "../../lib/format.ts";
import { isFailure, stateLabel } from "../../lib/states.ts";
import { branchOf, placeOf, titleOf } from "../runs/names.ts";
import { plain, settled } from "./ansi.ts";
import { goneWords } from "./gone.ts";

/** Frames in a read, the most the controller gives. */
const FRAMES = 500;
/** A line that does not end is passed on in parts of this size. */
const LONGEST = 64 << 10;

export type Read = <T>(path: string) => Promise<Loaded<T>>;

/**
 * Piece by piece, with at most one page of one log held. It throws when a read fails: half of it must not pass for all.
 * What failed comes first. Only the last attempt of each job is in it, without colours and other terminal codes.
 */
export async function* runText(run: Run, read: Read): AsyncGenerator<string> {
  const branch = branchOf(run);
  yield `${placeOf(run)} #${run.number}: ${stateLabel(run.state)}\n${oneLine(titleOf(run))}\n${branch ? `Branch ${oneLine(branch)}, commit` : "Commit"} ${run.sha}\n`;
  for (const job of [...run.jobs.filter(({ state }) => isFailure(state)), ...run.jobs.filter(({ state }) => !isFailure(state))]) yield* jobText(job, read);
}

async function* jobText(job: Job, read: Read): AsyncGenerator<string> {
  const { leased_ms: from, terminal_ms: to } = job.timestamps;
  const facts = [stateLabel(job.state), from !== null && to !== null ? `took ${clock(to - from)}` : "", job.attempt_number > 1 ? `attempt ${job.attempt_number}` : ""].filter(Boolean);
  yield `\n===== ${oneLine(job.name)}: ${facts.join(", ")} =====\n`;
  if (!job.attempt) return;
  const at = `/api/v1/attempts/${job.attempt}`;
  const steps = await read<AttemptSteps>(`${at}/steps`);
  if (!steps.ok) throw new Error(steps.error.message);
  const known = new Map(steps.value.present ? steps.value.steps.map((step) => [step.index, step]) : []);
  const lines = new Lines();
  let step = -1;
  for (let after = 0; ; ) {
    const page = await read<LogPage>(`${at}/logs?after=${after}&limit=${FRAMES}`);
    if (!page.ok) {
      if (page.error.status !== 404 || after) throw new Error(page.error.message);
      return yield "(This job left no log.)\n";
    }
    const { frames, next_after, complete, gaps, expired_ms, deleted_by } = page.value;
    if (expired_ms !== undefined) return yield `(This log was deleted. ${oneLine(goneWords({ expired_ms, deleted_by }))})\n`;
    let out = "";
    for (const frame of frames) {
      if (frame.step !== step) {
        step = frame.step;
        const record = known.get(step);
        out += `${lines.end()}\n--- ${record ? `${oneLine(record.id)}: ${stateLabel(record.outcome, record.allowed)}${record.exit_code ? `, exit code ${record.exit_code}` : ""}` : `Step ${step + 1}`} ---\n`;
      }
      out += lines.take(frame.text);
    }
    if (next_after === null) {
      out += lines.end();
      if (gaps.length) out += "(Parts of this log were lost before they were stored.)\n";
      if (!complete) out += job.terminal ? "(The worker was lost. This log has no end.)\n" : "(The job was still running when this was saved.)\n";
      return yield out;
    }
    yield out;
    after = next_after;
  }
}

/** Frames end anywhere, and only of a whole line is it known what a terminal would show of it. */
class Lines {
  #rest = "";

  take(text: string): string {
    const all = this.#rest + text;
    const end = all.length - all.lastIndexOf("\n") > LONGEST ? all.length : all.lastIndexOf("\n") + 1;
    this.#rest = all.slice(end);
    return shown(all.slice(0, end));
  }

  /** What is left, as a line of its own. */
  end(): string {
    const rest = shown(this.#rest);
    this.#rest = "";
    return rest && `${rest}\n`;
  }
}

const shown = (text: string) => (/[\x1b\r]/.test(text) ? text.split("\n").map((line) => plain(settled(line))).join("\n") : text);
const oneLine = (text: string) => plain(text).replace(/\s+/g, " ").slice(0, 300);
