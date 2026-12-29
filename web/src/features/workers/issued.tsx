"use client";
import { useRouter } from "next/navigation";
import { type ReactNode, useEffect, useRef, useState } from "react";
import type { EnrollmentDetail, EnrollmentState, Host, IssuedEnrollment, JobNetwork } from "@/api/administration";
import { get } from "@/api/browser";
import type { WorkerJobs } from "@/api/work";
import { BusyButton } from "@/components/form/busy-button";
import { say } from "@/components/form/messages";
import { useChange, why } from "@/components/form/use-change";
import { PageHead } from "@/components/page/page-head";
import { CopyButton } from "@/components/run/copy-button";
import { useChanges } from "@/components/shell/changes";
import { StateGlyph } from "@/components/state";
import { Elapsed } from "@/components/time/elapsed";
import { Button, buttonVariants } from "@/components/ui/button";
import { DownloadIcon } from "@/components/ui/icons";
import { Link } from "@/components/ui/link";
import { cores } from "@/lib/amounts";
import { useOverTime } from "@/lib/clock";
import { bytes, duration } from "@/lib/format";
import { now } from "@/lib/now";
import { workerHref } from "@/lib/places";
import { runHref } from "@/lib/routes";
import { stateLabel } from "@/lib/states";
import { cn } from "@/lib/utils";
import { Address, Command, Options } from "./command";
import { useWorkerActions } from "./controls";
import { SmallNote } from "./note";
import { tooSmall } from "./usual-job";

const EVERY_MS = 2000;
/** After this long without news somebody wonders whether it works. */
const HELP_MS = 60_000;

const ORDER: EnrollmentState[] = ["waiting", "installing", "enrolled", "connected"];

export default function Issued({ issued, network, at, address, onAgain }: { issued: IssuedEnrollment; network: JobNetwork; at: number; address: string | null; onAgain: () => void }) {
  const { state, since, machine, removed, lost, reread } = useEnrollment(issued.id, at);
  const { remove, dialog } = useWorkerActions(reread);
  const { busy, press } = useChange();
  const page = useRef<HTMLDivElement>(null);
  useEffect(() => page.current?.querySelector("h1")?.focus(), []);
  const over = state === "expired" || state === "withdrawn" || removed;
  const reached = ORDER.indexOf(state);
  const ready = state === "connected" && machine?.ready === true;
  const late = useOverTime((time) => Number(time - since > HELP_MS), !over && !ready) === 1;
  const name = machine?.name ?? "the machine";
  const small = ready ? tooSmall(machine.host) : null;

  const title = removed
    ? "The worker was removed again"
    : state === "expired"
      ? "The command expired unused"
      : state === "withdrawn"
        ? "The command was withdrawn"
        : state === "waiting"
          ? "Run this command on the machine"
          : state === "installing"
            ? "The machine is installing the worker"
            : state === "enrolled"
              ? `Waiting for ${name} to connect`
              : ready
                ? small
                  ? `${name} is ready, but only for small jobs`
                  : `${name} is ready for jobs`
                : `${name} is connected, but cannot run jobs`;

  return (
    <div ref={page}>
      <PageHead
        title={title}
        facts={
          over
            ? removed
              ? "To bring it back, add it again."
              : "No machine was added with it."
            : state === "waiting"
              ? "It works once and is shown only now. Whoever runs it adds a machine that gets the source code and secrets of its jobs."
              : state === "connected" && machine
                ? `${machine.source ? `It connects from ${machine.source}. ` : ""}If you do not know this machine, remove it at once.`
                : "This page goes on by itself."
        }
        actions={
          over ? (
            <Button variant="primary" onClick={onAgain}>
              New command
            </Button>
          ) : state === "connected" && machine ? (
            <>
              <Button variant="danger-quiet" onClick={() => remove({ id: machine.id, name: machine.name, work: null })}>
                Remove
              </Button>
              <Button onClick={onAgain}>Add another</Button>
              <Link href={workerHref(machine.id)} className={buttonVariants({ variant: ready ? "primary" : "secondary" })}>
                Open worker
              </Link>
            </>
          ) : null
        }
      />
      {state === "waiting" ? (
        <div className="px-(--gutter) pb-5">
          <CommandBox text={issued.command} />
          <div className="mt-3 flex max-w-4xl items-start justify-between gap-4">
            <InSteps issued={issued} />
            <BusyButton variant="ghost" className="-mt-1.5 -mr-3 shrink-0" busy={busy !== null} onClick={() => press("withdraw", `/api/v1/admin/worker-enrollments/${issued.id}`, { method: "DELETE" }, "The command no longer works.", "The command still works.").then((done) => done && reread())}>
              Withdraw
            </BusyButton>
          </div>
        </div>
      ) : null}
      {small ? <SmallNote of={small} /> : null}
      {over ? null : (
        <ol aria-label="How far the machine is" className="border-t">
          <Step at={0} reached={reached} name="Command run" since={since} doing={<Expiry ms={issued.expires_ms} />} help={late ? <WaitingHelp url={issued.script.url} /> : null} />
          <Step at={1} reached={reached} name="Worker installed" since={since} doing="It downloads the worker, checks the machine and sets up the service" help={late ? <>The terminal on the machine says what it is doing, and why if it stopped. A command that stopped before the machine was enrolled can be run again.</> : null} />
          <Step at={2} reached={reached} name="Connected to the controller" since={since} doing="Enrolled, waiting for it to connect" help={late ? <EnrolledHelp address={address} /> : null} />
          <Step
            at={3}
            reached={ready ? 4 : reached}
            name="Sandbox checked"
            since={since}
            failed={state === "connected" && machine?.ready === false}
            doing={machine ? "Connected, but it cannot run jobs. This goes on once it can" : "Checking the sandbox"}
            done={machine ? sizeOf(machine) : null}
            help={
              machine && !machine.ready ? (
                <>
                  The reason is on the machine:
                  <Command text="systemctl status sentinel-worker" />
                </>
              ) : null
            }
          />
          {ready && machine ? <FirstJob id={machine.id} at={since} offline={network === "none"} /> : <Step at={4} reached={reached} name="First job" since={since} />}
        </ol>
      )}
      {lost ? (
        <p role="status" className="border-t px-(--gutter) py-3 text-warn">
          The controller does not answer. This page tries again; the machine goes on without it.
        </p>
      ) : null}
      {dialog}
    </div>
  );
}

const sizeOf = ({ arch, isolation, host: { reported } }: Host) =>
  [cores(reported.cpu_millis), `${bytes(reported.memory_bytes)} of memory`, arch, isolation.length ? `runs ${isolation.map((kind) => (kind === "microvm" ? "microVMs" : kind === "container" ? "containers" : "jobs on the machine itself")).join(" and ")}` : null].filter(Boolean).join(", ");

/** One thing the machine has to do. Only the one it is at says more than its name. */
function Step({ at, reached, name, doing, done, help, since, failed }: { at: number; reached: number; name: string; doing?: ReactNode; done?: ReactNode; help?: ReactNode; since: number; failed?: boolean }) {
  const current = at === reached;
  return (
    <li aria-current={current ? "step" : undefined} className="grid grid-cols-[14px_minmax(0,1fr)_auto] gap-x-3 border-b px-(--gutter) py-3">
      <StateGlyph state={failed ? "warning" : at < reached ? "passed" : current ? "running" : "blocked"} className="mt-[3px]" />
      <div className="min-w-0">
        <p className={cn("font-medium", at > reached && "font-normal text-muted-foreground")}>
          {name}
          <span className="sr-only">{at < reached ? " (done)" : current ? " (now)" : " (not yet)"}</span>
        </p>
        {current && doing ? <p className="text-muted-foreground">{doing}.</p> : null}
        {at < reached && done ? <p className="text-muted-foreground">{done}</p> : null}
        {current && help ? <div className="arrive mt-2 max-w-[72ch] text-muted-foreground">{help}</div> : null}
      </div>
      {current ? <Elapsed since={since} className="text-muted-foreground" /> : null}
    </li>
  );
}

function Expiry({ ms }: { ms: number }) {
  const minutes = useOverTime((time) => Math.max(0, Math.round((ms - time) / 60_000)));
  return <>Waiting for the machine. The command expires in {minutes > 90 ? duration(minutes * 60_000) : `${minutes} ${minutes === 1 ? "minute" : "minutes"}`}</>;
}

function WaitingHelp({ url }: { url: string }) {
  const host = url.match(/^https?:\/\/([^/]+)/)?.[1] ?? "the controller";
  return (
    <>
      Nothing has come from the machine yet. If you ran the command there:
      <ul className="mt-1 flex list-disc flex-col gap-1 pl-4 marker:text-faint">
        <li>
          It has to reach <Address>{host}</Address> over HTTPS. This says whether it does:
          <Command text={`curl -fsSI ${url}`} />
        </li>
        <li>
          If curl speaks of a certificate that is not yet valid or has expired, the clock of the machine is wrong. This sets it:
          <Command text="sudo timedatectl set-ntp true" />
        </li>
        <li>It has to run as root, or with sudo, on a Linux machine with systemd.</li>
        <li>Copy the whole command: its last line is EOF.</li>
      </ul>
    </>
  );
}

function EnrolledHelp({ address }: { address: string | null }) {
  const [, host, port] = address?.match(/^\[?(.+?)\]?:(\d+)$/) ?? [];
  return (
    <>
      The worker is installed, but does not get through to <Address>{address ?? "the controller"}</Address>. Mostly that port is closed in the controller's firewall. This says on the machine whether it is open:
      {host && port ? <Command text={`timeout 5 bash -c '</dev/tcp/${host}/${port}' && echo open`} /> : null}
      <p className="mt-2">If it is open, the worker says what is wrong:</p>
      <Command text="journalctl -u sentinel-worker -n 50" />
    </>
  );
}

/** The last step: only a job shows that everything works. */
function FirstJob({ id, at, offline }: { id: string; at: number; /** Its jobs have no network. */ offline: boolean }) {
  const [ran, setRan] = useState<WorkerJobs | "hidden" | null>(null);
  async function look() {
    const answer = await get<WorkerJobs>(`/api/v1/workers/${id}/jobs`);
    if (answer.ok) setRan(answer.value);
    // The pool is not one of the reader's.
    else if (answer.error.status === 404) setRan("hidden");
    else return answer.error;
    return null;
  }
  const latest = useRef(look);
  useEffect(() => void latest.current(), []);
  useChanges(WORKERS, at, look);
  const job = ran && ran !== "hidden" ? ran.jobs[0] : null;
  if (ran === "hidden") return <Step at={0} reached={1} name="First job" since={at} done="Its jobs can be seen by members of an organization that may use it." />;
  if (!job) return <Step at={0} reached={0} name="First job" since={at} doing={`It takes the next job that fits${offline ? " and does not ask for the network" : ""}. Push to a repository, or run something again, to see it work`} />;
  const over = job.to_ms !== null;
  return (
    <li className="grid grid-cols-[14px_minmax(0,1fr)_auto] gap-x-3 border-b px-(--gutter) py-3">
      <StateGlyph state={job.state ?? "running"} className="mt-[3px]" />
      <div className="min-w-0">
        <p className="font-medium">First job</p>
        <p className="text-muted-foreground">
          <Link href={runHref(job.run)} className="text-foreground underline decoration-line-strong hover:decoration-current">
            {job.name}
          </Link>{" "}
          of {job.repository.tenant}/{job.repository.name}
          {over && job.state ? `: ${stateLabel(job.state).toLowerCase()}` : " is running"}
        </p>
      </div>
      {over ? <span className="text-muted-foreground">{duration(job.to_ms! - job.from_ms)}</span> : <Elapsed since={job.from_ms} className="text-muted-foreground" />}
    </li>
  );
}
const WORKERS = ["workers"] as const;

const CommandBox = ({ text, label = "Command that adds the worker" }: { text: string; label?: string }) => (
  <div className="max-w-4xl overflow-hidden rounded-md border bg-well">
    <pre tabIndex={0} role="region" aria-label={label} className="max-h-72 overflow-auto px-3 py-3 font-mono text-xs leading-5 [overflow-wrap:anywhere] whitespace-pre-wrap focus-visible:outline-offset-[-2px]">
      <Options text={text.trimEnd()} />
    </pre>
    <div className="flex justify-end border-t px-2 py-2">
      <CopyButton text={text} variant="primary" className="max-sm:w-full">
        Copy command
      </CopyButton>
    </div>
  </div>
);

/** For people who want to read the installer before it runs, or to keep the secret out of the shell's history. */
function InSteps({ issued: { command, secret, script } }: { issued: IssuedEnrollment }) {
  // What was chosen stands in the command, and has to stand here too.
  const chosen = command.match(/\sinstall (.+) <</)?.[1];
  const commands = `curl -fsSL ${script.url} -o install.sh\necho "${script.sha256}  install.sh" | sha256sum -c\nsudo sh install.sh install${chosen ? ` ${chosen}` : ""} < enrollment\nrm enrollment\n`;
  function download() {
    const url = URL.createObjectURL(new Blob([`${secret}\n`], { type: "text/plain" }));
    Object.assign(document.createElement("a"), { href: url, download: "enrollment" }).click();
    // The browser reads the address after the click returns.
    setTimeout(() => URL.revokeObjectURL(url), 60_000);
  }
  return (
    <details className="min-w-0 flex-1">
      <summary className="w-fit text-muted-foreground hover:text-foreground">I prefer files</summary>
      <div className="mt-3 flex flex-col items-start gap-3">
        <p className="max-w-[72ch] text-muted-foreground">Save the secret as a file named enrollment and put it on the machine. Then run these beside it. You can read install.sh before the third.</p>
        <Button onClick={download}>
          <DownloadIcon />
          Save the secret
        </Button>
        <div className="flex! w-full">
          <CommandBox text={commands} label="Commands for the files" />
        </div>
      </div>
    </details>
  );
}

/** Follows one enrollment until it can change no more. No event tells of it, so it is asked for while somebody looks. */
function useEnrollment(id: string, at: number) {
  const router = useRouter();
  const [found, setFound] = useState<EnrollmentDetail | null>(null);
  const [since, setSince] = useState(at);
  const [lost, setLost] = useState(false);
  const [asked, setAsked] = useState(0);
  const last = useRef("waiting");
  useEffect(() => {
    const stop = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    const look = async () => {
      if (document.visibilityState === "visible") {
        const result = await get<EnrollmentDetail>(`/api/v1/admin/worker-enrollments/${id}`, stop.signal).catch(() => null);
        if (!result || stop.signal.aborted) return;
        setLost(!result.ok);
        if (result.ok) {
          const { state, machine, worker } = result.value;
          setFound(result.value);
          const next = `${state}${machine?.ready ? " ready" : ""}`;
          if (last.current !== next) {
            last.current = next;
            setSince(now());
            say(SAID[next] ?? `The command is ${state}.`);
            // The rest of the page lists the commands that are not used yet.
            router.refresh();
          }
          if ((worker && !machine) || state === "expired" || state === "withdrawn" || (state === "connected" && machine?.ready && !machine.uninstall_requested_ms)) return;
        }
      }
      timer = setTimeout(look, EVERY_MS);
    };
    void look();
    return () => {
      stop.abort();
      clearTimeout(timer);
    };
  }, [id, router, asked]);
  const machine = found?.machine ?? null;
  return { state: found?.state ?? "waiting", since, machine, removed: Boolean(found?.worker && (!machine || machine.uninstall_requested_ms)), lost, reread: () => setAsked((n) => n + 1) };
}
const SAID: Record<string, string> = {
  installing: "The machine is installing the worker.",
  enrolled: "The machine is enrolled and has not connected yet.",
  connected: "The worker is connected, but cannot run jobs.",
  "connected ready": "The worker is ready for jobs.",
};
