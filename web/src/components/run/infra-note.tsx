import { logHref } from "@/lib/routes";
import type { FailureGroup } from "@/features/runs/failures";
import { buttonVariants } from "@/components/ui/button";
import { Link } from "@/components/ui/link";
import { words } from "@/lib/format";

const WHY: Record<string, string> = {
  worker_lost: "The worker was lost while the job ran.",
  lease_expired: "The worker stopped answering while the job ran.",
  reconciled: "The worker came back without the job.",
  preparation: "The job could not be set up: its checkout, image or container.",
  runtime: "The container or virtual machine failed.",
  publication: "What the job made could not be stored.",
  queue_timeout: "No worker took the job in time.",
};

/** A failure of the machine: said in the head of the run, without the colour of a failure. */
export function InfraNote({ run, group }: { run: string; group: FailureGroup }) {
  const { jobs, failure_class } = group;
  const [job] = jobs;
  return (
    <div className="px-(--gutter) pb-4 md:pl-[calc(var(--gutter)+1.5rem)]">
      <h2 className="text-lg">The worker failed, not your change.</h2>
      <p className="mt-0.5 text-muted-foreground">
        <span className="font-medium text-foreground">{jobs.length === 1 ? job!.name : `${jobs.length} jobs`}</span>: {(failure_class && WHY[failure_class]) ?? (failure_class ? `${words(failure_class)}.` : "Nothing more is known.")}
      </p>
      {job!.attempt ? (
        <Link href={logHref(run, job!.attempt)} className={buttonVariants({ size: "sm", className: "mt-3" })}>
          Open log
        </Link>
      ) : null}
    </div>
  );
}
