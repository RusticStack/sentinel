import { explain, post } from "@/api/browser";
import type { Job, Run } from "@/api/types";
import Confirm from "@/components/form/confirm";
import { toast } from "@/components/form/messages";

export type Question = { ask: "cancel"; job: Job | null } | { ask: "rerun"; jobs: "failed" | "all" };

/** Asks before a run or a job is stopped, and before jobs run again that may deploy. Load it with `later`. */
export default function RunQuestion({ run, question, onRerun, onClose }: { run: Run; question: Question; onRerun: (jobs: "failed" | "all") => Promise<void>; onClose: () => void }) {
  if (question.ask === "rerun") {
    const all = question.jobs === "all";
    return (
      <Confirm
        title={all ? "Run every job again?" : "Run the failed jobs again?"}
        action={all ? "Run again" : "Run failed jobs again"}
        keep="Not now"
        onConfirm={async () => {
          await onRerun(question.jobs);
          return null;
        }}
        onClose={onClose}
      >
        <p>{all ? "The same commit, pipeline and inputs. What the jobs did outside, such as a deployment, they do again." : "This run belongs to a branch. Jobs that were skipped because of a failure, such as a deployment, run after the ones they need."}</p>
      </Confirm>
    );
  }
  const { job } = question;
  return (
    <Confirm
      title={job ? `Cancel ${job.name}?` : "Cancel this run?"}
      action={job ? "Cancel job" : "Cancel run"}
      keep="Keep running"
      onConfirm={async () => {
        const result = await post(job ? `/api/v1/jobs/${job.id}/cancel` : `/api/v1/runs/${run.id}/cancel`);
        if (!result.ok) return explain(result.error);
        toast("done", "Canceling. Work that has started is being stopped.");
        return null;
      }}
      onClose={onClose}
    >
      <p>{job ? "The job is stopped, and jobs that need it will not run." : "Every unfinished job is stopped."} What they wrote to their logs stays.</p>
    </Confirm>
  );
}
