"use client";
import { useRouter } from "next/navigation";
import { type ReactNode, useEffect, useRef, useState } from "react";
import type { Enrollment, EnrollmentDetail, EnrollmentState, Host, IssuedEnrollment, JobNetwork, Pool, WorkerSetup } from "@/api/administration";
import { get } from "@/api/browser";
import type { WorkerJobs } from "@/api/work";
import { BusyButton } from "@/components/form/busy-button";
import { Choices } from "@/components/form/choices";
import { Field } from "@/components/form/field";
import { FormProblem } from "@/components/form/form-problem";
import { say } from "@/components/form/messages";
import { useChange, why } from "@/components/form/use-change";
import { type Problems, useForm } from "@/components/form/use-form";
import { sentence } from "@/components/page/load";
import { PageHead } from "@/components/page/page-head";
import { CopyButton } from "@/components/run/copy-button";
import { useChanges } from "@/components/shell/changes";
import { StateGlyph } from "@/components/state";
import { Ago, Elapsed } from "@/components/time/elapsed";
import { Button, buttonVariants } from "@/components/ui/button";
import { DownloadIcon } from "@/components/ui/icons";
import { Input } from "@/components/ui/input";
import { Link } from "@/components/ui/link";
import { NativeSelect } from "@/components/ui/native-select";
import { listed } from "@/features/runs/names";
import { cores, DAY } from "@/lib/amounts";
import { useNow, useOverTime } from "@/lib/clock";
import { bytes, duration } from "@/lib/format";
import { now } from "@/lib/now";
import { workerHref } from "@/lib/places";
import { runHref } from "@/lib/routes";
import { stateLabel } from "@/lib/states";
import { cn } from "@/lib/utils";
import { Command } from "./command";
import { useWorkerActions } from "./controls";
import { FIELDS, textsOf } from "./limits";
import { readPolicy } from "./policy";

const HOUR = 3_600_000;
const EVERY_MS = 2000;
/** After this long without news somebody wonders whether it works. */
const HELP_MS = 60_000;
const NAME = /^(?!-)[A-Za-z0-9._-]{1,64}$/;
/** What the first pool is called where there is none. */
const FIRST_POOL = "default";

interface AddProps {
  setup: WorkerSetup;
  /** The pools that are in use. */
  pools: Pool[];
  /** The reader's organizations, which may use a pool that is made here. */
  organizations: string[];
  /** Commands that were given out before. */
  unused: ReactNode;
  /** A job waits for a worker that gives it the network. */
  wanted: boolean;
  /** What else there is to say before a command is made. */
  children: ReactNode;
}

export function AddWorker(props: AddProps) {
  const [issued, setIssued] = useState<{ of: IssuedEnrollment; network: JobNetwork; at: number } | null>(null);
  return issued ? <Issued key={issued.of.id} issued={issued.of} network={issued.network} at={issued.at} address={props.setup.address ?? null} onAgain={() => setIssued(null)} /> : <Terms {...props} onIssued={(of, network) => setIssued({ of, network, at: now() })} />;
}

function Terms({ setup, wanted, pools, organizations, unused, children, onIssued }: AddProps & { onIssued: (issued: IssuedEnrollment, network: JobNetwork) => void }) {
  const { send } = useChange();
  const { form, problems, busy } = useForm(submit);
  const [options, setOptions] = useState(false);
  // Neither answer is harmless, so nobody gets one without having seen it: without the network builds wait for ever,
  // with it any code that runs can talk to the outside.
  const [network, setNetwork] = useState<JobNetwork | "">(wanted ? "egress" : "");
  /** Made by an earlier try whose command was then refused. */
  const made = useRef<string | null>(null);
  // The page is read again once the pool is there, and the form must not change under the person.
  const [first] = useState(!pools.length);

  async function makePool(): Promise<{ id: string } | { problem: string }> {
    if (made.current) return { id: made.current };
    const pool = await send<{ id: string }>("pool", "/api/v1/admin/pools", { body: { name: FIRST_POOL, kind: "shared" } });
    if (!pool.ok) return { problem: pool.error.status === 409 ? `There is a pool named ${FIRST_POOL} already. Load this page again.` : why(pool.error) };
    for (const slug of organizations) {
      const granted = await send("grant", `/api/v1/admin/pools/${pool.value.id}/grants/${encodeURIComponent(slug)}`, { method: "PUT" });
      if (!granted.ok) return { problem: `The pool is there, but ${slug} may not use it yet. ${why(granted.error)}` };
    }
    made.current = pool.value.id;
    return pool.value;
  }

  async function submit(values: Record<string, string>): Promise<Problems | void> {
    const name = (values.name ?? "").trim();
    const { policy, problems: wrong } = readPolicy(textsOf(values), null);
    const found: Problems = { ...(name && !NAME.test(name) ? { name: "Use up to 64 letters, digits, dots, dashes and underscores." } : null), ...wrong };
    if (Object.keys(wrong).length) setOptions(true);
    // The fields that are wrong may be in the part that opens with this, and take focus once it is open.
    await new Promise(requestAnimationFrame);
    if (Object.keys(found).length) return found;
    if (!network) return { job_network: "Choose one." };
    const pool = first ? await makePool() : { id: values.pool ?? pools[0]!.id };
    if ("problem" in pool) return { form: pool.problem };
    const result = await send<IssuedEnrollment>("issue", "/api/v1/admin/worker-enrollments", { body: { pool: pool.id, ...(name ? { name } : null), lifetime_ms: Number(values.hours) * HOUR, job_network: network, ...policy } });
    if (result.ok) return onIssued(result.value, network);
    const { problems: unready } = result.error.details ?? {};
    return { form: Array.isArray(unready) ? unready.map(({ message }) => sentence(String(message))).join(" ") : why(result.error) };
  }

  const only = pools.length === 1 ? pools[0]! : null;
  return (
    <>
      <PageHead title="Add a worker" facts="You get one command to run on the machine. This page then shows how it comes in." />
      <div className="border-t px-(--gutter) py-5">
        <form {...form} aria-label="Add a worker" className="flex max-w-xl flex-col gap-5">
          <Needs setup={setup} />
          <div className={cn("grid gap-4", !only && !first && "sm:grid-cols-2")}>
            <Field label="Name" hint="Leave it empty to use the machine's host name." error={problems.name} className="content-start">
              {(wiring) => <Input {...wiring} name="name" autoComplete="off" autoCapitalize="none" spellCheck={false} maxLength={64} />}
            </Field>
            {only || first ? null : (
              <Field label="Pool" hint="Decides whose jobs it runs." className="content-start">
                {(wiring) => (
                  <NativeSelect {...wiring} name="pool" className="flex! w-full">
                    {pools.map(({ id, name, kind, owner, grants }) => (
                      <option key={id} value={id}>
                        {name} ({kind === "dedicated" ? `only ${owner}` : grants.length ? listed(grants) : "nobody yet"})
                      </option>
                    ))}
                  </NativeSelect>
                )}
              </Field>
            )}
          </div>
          {first || only ? (
          <p className="text-muted-foreground">
            {first
              ? `It will run the jobs of ${organizations.length ? listed(organizations) : "nobody yet"}: a shared pool named ${FIRST_POOL} is made for that.`
              : only
                ? `It will run the jobs of ${only.kind === "dedicated" ? only.owner : only.grants.length ? listed(only.grants) : "nobody yet"}, in pool ${only.name}.`
                : null}
          </p>
          ) : null}
          <Choices
            legend="May jobs on this machine use the network?"
            name="job_network"
            chosen={network}
            onChoose={(value) => setNetwork(value as JobNetwork)}
            error={problems.job_network}
            options={[
              { value: "egress", label: "Yes", hint: "Builds can download dependencies. Choose this for code you trust." },
              { value: "none", label: "No", hint: "Jobs only see what is in the repository and the image." },
            ]}
          />
          {wanted ? <p className="-mt-3 text-xs text-muted-foreground">A job that waits now asks for the network, so yes is chosen. With no, it waits for another worker.</p> : null}
          <details open={options} onToggle={(event) => setOptions(event.currentTarget.open)}>
            <summary className="w-fit text-muted-foreground hover:text-foreground">Limits, priority and expiry</summary>
            <div className="mt-4 grid gap-x-4 gap-y-5 sm:grid-cols-2">
              {FIELDS.map(({ name, label, hint, unit, mode }) => (
                <Field key={name} label={unit ? `${label}, ${unit}` : label} hint={hint} error={problems[name]}>
                  {(wiring) => <Input {...wiring} name={name} inputMode={mode} autoComplete="off" defaultValue={name === "priority" ? "0" : ""} />}
                </Field>
              ))}
              <Field label="The command works for" hint="And only once, whatever you choose.">
                {(wiring) => (
                  <NativeSelect {...wiring} name="hours" defaultValue="1" className="flex! w-full">
                    <option value="1">1 hour</option>
                    <option value="8">8 hours</option>
                    <option value="24">24 hours</option>
                  </NativeSelect>
                )}
              </Field>
            </div>
          </details>
          <FormProblem>{problems.form}</FormProblem>
          <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
            <BusyButton type="submit" variant="primary" busy={busy} disabled={!network} className="max-sm:w-full">
              {busy ? "Creating the command…" : "Create command"}
            </BusyButton>
            {network ? null : <p className="text-xs text-muted-foreground">Answer the question about the network first.</p>}
          </div>
        </form>
      </div>
      {unused}
      {children}
    </>
  );
}

/** What has to be true of the machine and of the way to the controller, before the command is there. */
const Needs = ({ setup: { archs, address, private: hidden, listen } }: { setup: WorkerSetup }) => (
  <ul className="flex list-disc flex-col gap-1 pl-4 text-muted-foreground marker:text-faint">
    <li>A Linux machine with systemd{archs?.length ? `, ${archs.join(" or ")}` : ""}, on which you are root.</li>
    {hidden ? (
      <li>
        Workers must be on the same private network as <Address>{listen ?? address}</Address>.
      </li>
    ) : (
      <li>
        Workers connect out to <Address>{address}</Address>. Open this TCP port on the controller's firewall; workers need no open port.
      </li>
    )}
  </ul>
);
const Address = ({ children }: { children: ReactNode }) => <code className="font-mono text-xs break-all text-foreground">{children}</code>;

const ORDER: EnrollmentState[] = ["waiting", "installing", "enrolled", "connected"];

function Issued({ issued, network, at, address, onAgain }: { issued: IssuedEnrollment; network: JobNetwork; at: number; address: string | null; onAgain: () => void }) {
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
                ? `${name} is ready for jobs`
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
          ) : state === "waiting" ? (
            <BusyButton busy={busy !== null} onClick={() => press("withdraw", `/api/v1/admin/worker-enrollments/${issued.id}`, { method: "DELETE" }, "The command no longer works.", "The command still works.").then((done) => done && reread())}>
              Withdraw
            </BusyButton>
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
          <InSteps issued={issued} />
        </div>
      ) : null}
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
    <pre tabIndex={0} role="region" aria-label={label} className="max-h-72 overflow-auto px-3 py-3 font-mono text-xs leading-5 break-all whitespace-pre-wrap focus-visible:outline-offset-[-2px]">
      {text.trimEnd()}
    </pre>
    <div className="flex justify-end border-t px-2 py-2">
      <CopyButton text={text} variant="primary" className="max-sm:w-full">
        Copy command
      </CopyButton>
    </div>
  </div>
);

/** For people who want to read the installer before it runs, or to keep the secret out of the shell's history. */
function InSteps({ issued: { secret, script } }: { issued: IssuedEnrollment }) {
  const commands = `curl -fsSL ${script.url} -o install.sh\necho "${script.sha256}  install.sh" | sha256sum -c\nsudo sh install.sh install < enrollment\nrm enrollment\n`;
  function download() {
    const url = URL.createObjectURL(new Blob([`${secret}\n`], { type: "text/plain" }));
    Object.assign(document.createElement("a"), { href: url, download: "enrollment" }).click();
    // The browser reads the address after the click returns.
    setTimeout(() => URL.revokeObjectURL(url), 60_000);
  }
  return (
    <details className="mt-3">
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

/** Commands that were given out and not used yet: each is a way in, so each can be closed. */
export function Unused({ enrollments, pools }: { enrollments: Enrollment[]; pools: Pool[] }) {
  const { busy, press } = useChange();
  const time = useNow(false);
  return (
    <ul>
      {enrollments.map(({ id, pool, state, created_ms, expires_ms }) => {
        const where = pools.find((each) => each.id === pool)?.name ?? "unknown";
        return (
          <li key={id} className="flex items-center justify-between gap-4 border-t px-(--gutter) py-2">
            <span className="min-w-0">
              For pool {where}, made <Ago ms={created_ms} />
              <span className="block text-xs text-muted-foreground" suppressHydrationWarning>
                {state === "installing" ? "A machine is using it" : `Expires in ${duration(Math.min(DAY, Math.max(0, expires_ms - time)))}`}
              </span>
            </span>
            <BusyButton size="sm" busy={busy === id} onClick={() => press(id, `/api/v1/admin/worker-enrollments/${id}`, { method: "DELETE" }, "The command no longer works.", "The command still works.")}>
              Withdraw
            </BusyButton>
          </li>
        );
      })}
    </ul>
  );
}
