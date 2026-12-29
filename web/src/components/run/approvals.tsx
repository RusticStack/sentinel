"use client";
import { useEffect, useRef, useState } from "react";
import { explain, get, post } from "@/api/browser";
import type { Loaded } from "@/api/loaded";
import type { Approval, Approvals as Open, Job, Run } from "@/api/types";
import { BusyButton } from "@/components/form/busy-button";
import { Field } from "@/components/form/field";
import { toast } from "@/components/form/messages";
import { StateGlyph } from "@/components/state";
import { Ago } from "@/components/time/elapsed";
import { Input } from "@/components/ui/input";
import { Link } from "@/components/ui/link";
import { exactly } from "@/lib/format";
import { later } from "@/lib/later";
import { jobHref } from "@/lib/routes";
import { useZone } from "@/lib/zone";

const Confirm = later(() => import("@/components/form/confirm"));
const REASON_CHARS = 500;

/** What the jobs of a run ask before they go on, with the buttons for whoever may answer. */
export function Approvals({ run, first }: { run: Run; /** What the server read, so that no button comes later than the question. Null: nothing asked then. */ first: Loaded<Open> | null }) {
  const asking = run.jobs.filter(({ approval }) => approval?.state === "waiting");
  // A job that runs again asks again under the same name.
  const asked = asking.map(({ id, approval }) => `${id} ${approval!.asked_ms}`).join();
  // The run is the same document for every reader, so who may answer is asked for apart from it.
  const [open, setOpen] = useState(first);
  const known = useRef(first ? asked : "");
  useEffect(() => {
    if (!asked || asked === known.current) return;
    known.current = "";
    const stop = new AbortController();
    get<Open>(`/api/v1/approvals?run=${run.id}`, stop.signal).then(setOpen, () => {});
    return () => stop.abort();
  }, [run.id, asked]);
  const [refusing, setRefusing] = useState<Job | null>(null);
  if (!asking.length) return null;
  // Where that could not be read, the buttons are there and the controller decides.
  const listed = (job: Job) => (open?.ok ? open.value.approvals.find((each) => each.job.id === job.id) : undefined);
  const mayAnswer = (job: Job) => open !== null && (!open.ok || listed(job) !== undefined);
  return (
    <section aria-label="Waits for approval" className="max-h-[40vh] shrink-0 overflow-y-auto border-b bg-warn-tint">
      <ul className="divide-y">
        {asking.map((job) => (
          <Asking key={job.id} run={run} job={job} approval={job.approval!} may={mayAnswer(job)} stakes={listed(job)} onRefuse={() => setRefusing(job)} />
        ))}
      </ul>
      {refusing ? <Refuse job={refusing} onClose={() => setRefusing(null)} /> : null}
    </section>
  );
}

function Asking({ run, job, approval, may, stakes, onRefuse }: { run: Run; job: Job; approval: Approval; may: boolean; stakes: Open["approvals"][number] | undefined; onRefuse: () => void }) {
  const zone = useZone();
  const [busy, setBusy] = useState(false);
  async function approve() {
    setBusy(true);
    const result = await post(`/api/v1/jobs/${job.id}/approve`, { asked_ms: approval.asked_ms });
    setBusy(false);
    if (result.ok) toast("done", `${job.name} goes on.`);
    else toast("failed", `${job.name} was not approved. ${explain(result.error)}`);
  }
  const who = approval.by === "admins" ? `an administrator of ${run.repository.tenant}` : "somebody who may start runs here";
  return (
    <li className="flex flex-wrap items-center gap-x-6 gap-y-2 px-(--gutter) py-3">
      <div className="flex min-w-60 flex-1 items-start gap-2.5">
        <span className="flex h-5 shrink-0 items-center">
          <StateGlyph state="approval" />
        </span>
        <div className="min-w-0">
          <h2 className="font-medium [overflow-wrap:anywhere]">{approval.ask}</h2>
          <p className="mt-0.5 text-xs text-pretty text-muted-foreground [overflow-wrap:anywhere]">
            <Link href={jobHref(run.id, job.id)} className="text-foreground underline decoration-line-strong underline-offset-3 hover:decoration-current">
              {job.name}
            </Link>{" "}
            waits until {who} approves it{approval.not_author ? ", other than who caused the run" : ""}.{approval.author_unknown ? " No person is known to have caused this run, so nobody can be told from its author. Start a new run by hand, which makes you its author, and somebody else can approve that one." : null}{approval.asked_ms === null ? null : <> Asked <Ago ms={approval.asked_ms} />.</>}
            {approval.expires_ms === null ? null : <span suppressHydrationWarning> Without an answer it is canceled on {exactly(approval.expires_ms, zone).replace(/:\d\d$/, "")}.</span>}
          </p>
          {stakes?.secrets?.length ? (
            <p className="mt-1 text-xs [overflow-wrap:anywhere]">
              Approved, it gets <span className="font-mono">{stakes.secrets.map(({ name }) => name).join(", ")}</span>, which other jobs do not get.
            </p>
          ) : null}
          {stakes?.inputs?.length ? (
            <dl aria-label="Inputs of the run" className="mt-1 text-xs [overflow-wrap:anywhere]">
              {stakes.inputs.map(({ name, value }) => (
                <div key={name}>
                  <dt className="inline text-muted-foreground">Input {name}: </dt>
                  <dd className="inline font-mono whitespace-pre-wrap">{value}</dd>
                </div>
              ))}
            </dl>
          ) : null}
        </div>
      </div>
      {may ? (
        <div className="flex shrink-0 gap-2 max-sm:w-full max-sm:*:flex-1">
          <BusyButton variant="primary" busy={busy} onClick={() => void approve()} aria-label={`Approve ${job.name}`}>
            Approve
          </BusyButton>
          <BusyButton busy={busy} onClick={onRefuse} aria-label={`Refuse ${job.name}`}>
            Refuse
          </BusyButton>
        </div>
      ) : null}
    </li>
  );
}

function Refuse({ job, onClose }: { job: Job; onClose: () => void }) {
  const input = useRef<HTMLInputElement>(null);
  async function refuse(): Promise<string | null> {
    const reason = input.current?.value.trim();
    if (!reason) {
      input.current?.focus();
      return "Say why, for whoever reads the run.";
    }
    const result = await post(`/api/v1/jobs/${job.id}/refuse`, { asked_ms: job.approval!.asked_ms, reason });
    if (!result.ok) return explain(result.error);
    toast("done", `${job.name} was refused.`);
    return null;
  }
  return (
    <Confirm
      title={`Refuse ${job.name}?`}
      action="Refuse"
      keep="Not now"
      onConfirm={refuse}
      onClose={onClose}
      question={
        <Field label="Why" hint="The run shows it with your name.">
          {(wiring) => <Input ref={input} maxLength={REASON_CHARS} autoComplete="off" {...wiring} />}
        </Field>
      }
    >
      <p>The job ends as canceled, and jobs that need it will not run.</p>
    </Confirm>
  );
}

/** What became of a question that was answered, or that nobody answered. */
export function Answered({ approval }: { approval: Approval }) {
  const { state, ask, answered_ms, answered_by, reason } = approval;
  if (state !== "approved" && state !== "refused" && state !== "expired") return null;
  return (
    <p className="shrink-0 border-b px-(--gutter) py-2 text-xs text-muted-foreground [overflow-wrap:anywhere]">
      {ask}{" "}
      <span className="text-foreground">
        {state === "expired" ? "Nobody approved it in time" : `${state === "approved" ? "Approved" : "Refused"} by ${answered_by?.display_name ?? "somebody whose account is gone"}`}
      </span>
      {answered_ms === null ? null : <> <Ago ms={answered_ms} /></>}
      {reason ? `: ${reason}` : null}
    </p>
  );
}
