import { inWords } from "../../lib/in-words.ts";
import { isWorking, loadOf, type Machine } from "./machines.ts";

/**
 * The page in one sentence: what is missing, how much is in use, and what finds no place. `stuck`: jobs that no worker
 * can run. `all`: every organization's jobs are in it; otherwise the rest of a machine may be in use, which nobody says.
 */
export function sentenceOf(machines: Machine[], stuck: number, all: boolean): string {
  const connected = machines.filter(({ connected }) => connected);
  if (!connected.length) return machines.length ? `${machines.length === 1 ? "The only worker is" : `All ${machines.length} workers are`} offline, so nothing can run` : "No worker is connected, so nothing can run";
  const working = connected.filter(isWorking);
  const sums = working.map((machine) => loadOf(machine).cpu ?? [0, 0]);
  const [busy, whole] = [0, 1].map((i) => Math.round(sums.reduce((sum, pair) => sum + pair[i]!, 0) / 1000));
  const parts = [all ? `${busy!.toLocaleString("en")} of ${whole!.toLocaleString("en")} cores are busy` : `your jobs use ${busy!.toLocaleString("en")} of ${whole!.toLocaleString("en")} cores`];
  const offline = machines.length - connected.length;
  const unfit = connected.length - working.length;
  if (offline) parts.push(`${inWords(offline)} ${offline === 1 ? "worker is" : "workers are"} offline`);
  if (unfit) parts.push(`${inWords(unfit)} cannot run jobs`);
  if (stuck) parts.push(`${inWords(stuck)} ${stuck === 1 ? "job has" : "jobs have"} nowhere to run`);
  return parts.length > 2 ? `${parts.slice(0, -1).join(", ")} and ${parts.at(-1)}` : parts.join(", ");
}
