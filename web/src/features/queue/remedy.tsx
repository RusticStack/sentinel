import type { WaitReason } from "@/api/work";
import { Link } from "@/components/ui/link";
import { workersHref } from "@/lib/places";

/** What ends a wait that time alone does not. Null of the others. */
const REMEDIES: Record<string, string> = {
  no_worker: "Whoever administers this Sentinel adds one.",
  label_missing: "Give a worker the label, or change runs_on in the pipeline.",
  arch_mismatch: "Add such a worker, or change runs_on in the pipeline.",
  runtime_missing: "Add such a worker, or change runs_on in the pipeline.",
  no_matching_worker: "Add a larger worker, or give the job less under resources in the pipeline.",
  disk_short: "Free some disk on a worker, or let the job ask for less.",
  worker_offline: "Start one of them again. Its page says when it was last seen.",
};

export function Remedy({ of: { code, docker, usual_size }, className }: { of: WaitReason; className?: string }) {
  const remedy = docker ? "Only a worker with KVM can run such a job: add one, or leave out docker." : usual_size ? "It asks for as much as a job gets that names no resources. Add a larger worker, or give the job less under resources in the pipeline." : REMEDIES[code];
  return remedy ? (
    <span className={className}>
      {remedy}{" "}
      <Link href={workersHref()} className="underline decoration-line-strong underline-offset-3 hover:decoration-current">
        {code === "no_worker" ? "Add a worker" : "See the workers"}
      </Link>
    </span>
  ) : null;
}
