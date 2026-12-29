import type { WaitReason, Worker } from "@/api/work.ts";
import { cores } from "../../lib/amounts.ts";
import { bytes } from "../../lib/format.ts";

export interface Size {
  cpu_millis: number;
  memory_bytes: number;
  disk_bytes?: number;
}

export interface Fit {
  text: string;
  /** `fits`: it would do. `busy`: it would, once it is free. `other`: it lacks something that is no size. */
  is: "fits" | "busy" | "other" | "small" | "away";
}

const ARCHS: Record<string, string> = { aarch64: "arm64", x86_64: "amd64" };
const archOf = (arch: string) => ARCHS[arch] ?? arch;
const RUNTIME = { container: " in a container", microvm: " in a microVM", native: " without isolation" };
const runtimeOf = ({ os, isolation, docker }: WaitReason) => docker ? "a Docker engine" : `${os === "windows" ? "Windows" : "Linux"}${RUNTIME[isolation as keyof typeof RUNTIME] ?? ""}`;
const both = (names: string[]) => names.join(", ").replace(/, ([^,]*)$/, " and $1");

/** What a job asks for beyond its size, as far as its reason speaks of it. */
export function kindOf(reason: WaitReason): string[] {
  const { code, arch, labels = [] } = reason;
  if (code === "runtime_missing") return [runtimeOf(reason)];
  return [...(arch ? [archOf(arch)] : []), ...(labels.length ? [`the ${labels.length === 1 ? "label" : "labels"} ${both(labels)}`] : [])];
}

/** What of it a worker lacks. */
export function lacksOf({ arch, labels }: Pick<Worker, "arch" | "labels">, reason: WaitReason): string[] {
  // It is the reason only when no worker has it.
  if (reason.code === "runtime_missing") return [runtimeOf(reason)];
  return [...(reason.arch && reason.arch !== arch ? [archOf(reason.arch)] : []), ...(reason.labels ?? []).filter((label) => !labels.includes(label))];
}

const PARTS = ["cpu_millis", "memory_bytes", "disk_bytes"] as const;
const amount = (part: (typeof PARTS)[number], n: number) => (part === "cpu_millis" ? cores(n) : `${bytes(n)} of ${part === "memory_bytes" ? "memory" : "disk"}`);

/**
 * Whether a worker has room for a job, as far as sizes say. Why the job waits is the controller's to say. `every`: the
 * numbers are of everybody's jobs. Otherwise they are of the reader's alone, which says nothing of what is free.
 */
export function fitOf({ connected, draining, held_off_until_ms, capacity, held, free }: Pick<Worker, "connected" | "draining" | "held_off_until_ms" | "capacity" | "held" | "free">, needs: Size, every: boolean): Fit {
  if (!connected) return { is: "away", text: "Offline" };
  if (!capacity) return { is: "away", text: "Its size is not known yet" };
  const short = (of: Size) => PARTS.flatMap((part) => (needs[part] && of[part] !== undefined && of[part] < needs[part] ? [amount(part, needs[part] - of[part])] : []));
  const small = short(capacity);
  if (small.length) return { is: "small", text: `${small.join(" and ")} short` };
  if (draining) return { is: "away", text: "Draining" };
  if (held_off_until_ms) return { is: "away", text: "Held off, lost jobs" };
  if (!every) {
    const own = short({ cpu_millis: capacity.cpu_millis - held.cpu_millis, memory_bytes: capacity.memory_bytes - held.memory_bytes });
    return own.length ? { is: "busy", text: `Your jobs use it, ${own.join(" and ")} short now` } : { is: "fits", text: "Large enough" };
  }
  const taken = free ? short(free) : [];
  return taken.length ? { is: "busy", text: `Busy, ${taken.join(" and ")} short now` } : { is: "fits", text: "Has room" };
}

const ORDER: Fit["is"][] = ["fits", "busy", "other", "small", "away"];
/** The nearest first, and of equal ones the one that the reason names. */
export function fitsOf(workers: Worker[], needs: Size, reason: WaitReason, every: boolean): { worker: Worker; fit: Fit }[] {
  const lacking = ({ capacity }: Worker) => (capacity ? needs.cpu_millis / Math.max(1, capacity.cpu_millis) + needs.memory_bytes / Math.max(1, capacity.memory_bytes) : 0);
  return workers
    .map((worker) => {
      const fit = fitOf(worker, needs, every);
      const lacks = lacksOf(worker, reason);
      return { worker, lacks: lacks.length, fit: fit.is === "away" || !lacks.length ? fit : { is: "other" as const, text: `Lacks ${both(lacks)}${fit.is === "small" ? `, ${fit.text}` : ""}` } };
    })
    .sort((a, b) => ORDER.indexOf(a.fit.is) - ORDER.indexOf(b.fit.is) || a.lacks - b.lacks || Number(b.worker.id === reason.closest?.id) - Number(a.worker.id === reason.closest?.id) || lacking(a.worker) - lacking(b.worker))
    .map(({ worker, fit }) => ({ worker, fit }));
}
