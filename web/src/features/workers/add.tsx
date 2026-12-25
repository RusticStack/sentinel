"use client";
import { useRouter } from "next/navigation";
import { type SubmitEvent, useEffect, useRef, useState } from "react";
import type { Enrollment, EnrollmentDetail, EnrollmentState, IssuedEnrollment, Pool } from "@/api/administration";
import { get } from "@/api/browser";
import { cores, DAY } from "@/lib/amounts";
import { bytes, duration, shortId } from "@/lib/format";
import { workerHref } from "@/lib/places";
import { Button, buttonLook } from "@/ui/button";
import { Copy } from "@/ui/copy";
import { Field } from "@/ui/field";
import { useProblems } from "@/ui/problems";
import { Form } from "@/ui/form-parts";
import { Link } from "@/ui/link";
import { sentence } from "@/ui/load";
import { StateMark } from "@/ui/state";
import { useSeconds } from "@/ui/time";
import { say } from "@/ui/toast";
import { useChange, why } from "@/ui/use-change";
import { RemoveWorker } from "./controls";
import { type PolicyField, readPolicy } from "./policy";
import { PolicyFields, textsOf } from "./policy-fields";

const HOUR = 3_600_000;
const EVERY_MS = 2000;
const NAME = /^(?!-)[A-Za-z0-9._-]{1,64}$/;
const NO_LIMITS = { cpu: "", memory: "", disk: "", priority: "0" };

export function AddWorker({ pools }: { pools: Pool[] }) {
  const [issued, setIssued] = useState<IssuedEnrollment | null>(null);
  return issued ? (
    <Issued key={issued.id} issued={issued} pool={pools.find(({ id }) => id === issued.pool)?.name ?? ""} onAgain={() => setIssued(null)} />
  ) : (
    <Terms pools={pools} onIssued={setIssued} />
  );
}

function Terms({ pools, onIssued }: { pools: Pool[]; onIssued: (issued: IssuedEnrollment) => void }) {
  const { busy, send } = useChange();
  const { form, problems, show } = useProblems<"name" | "hours" | PolicyField>();
  const [options, setOptions] = useState(false);

  async function submit(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    const name = String(data.get("name")).trim();
    const hours = Number(data.get("hours"));
    const { policy, problems: wrong } = readPolicy(textsOf(data), null);
    const found = {
      ...(name && !NAME.test(name) ? { name: "Use up to 64 letters, digits, dots, dashes and underscores." } : null),
      ...wrong,
    };
    if (Object.keys(wrong).length) setOptions(true);
    // The fields that are wrong may be in the part that opens with this.
    await new Promise(requestAnimationFrame);
    if (!show(found)) return;
    const result = await send<IssuedEnrollment>("issue", "/api/v1/admin/worker-enrollments", {
      body: { pool: data.get("pool"), ...(name ? { name } : null), lifetime_ms: hours * HOUR, ...policy },
    });
    if (result.ok) return onIssued(result.value);
    const { problems: unready } = result.error.details ?? {};
    show({ form: Array.isArray(unready) ? unready.map(({ message }) => sentence(String(message))).join(" ") : why(result.error) });
  }

  return (
    <div className="max-w-2xl">
      <Form ref={form} label="Add a worker" onSubmit={submit} error={problems.form}>
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Pool" hint="Decides whose jobs it runs.">
            {(wiring) => (
              <select {...wiring} name="pool" className="field">
                {pools.map(({ id, name, kind, owner }) => (
                  <option key={id} value={id}>
                    {name} ({kind === "dedicated" ? `only ${owner}` : "shared"})
                  </option>
                ))}
              </select>
            )}
          </Field>
          <Field label="Name" hint="Empty: the machine's host name." error={problems.name}>
            {(wiring) => <input {...wiring} name="name" autoComplete="off" autoCapitalize="none" spellCheck={false} maxLength={64} className="field" />}
          </Field>
        </div>
        <details open={options} onToggle={(event) => setOptions(event.currentTarget.open)}>
          <summary className="min-h-8 py-1 font-semibold">Limits, priority and expiry</summary>
          <div className="mt-2 space-y-4">
            <PolicyFields texts={NO_LIMITS} problems={problems} />
            <Field label="The command works for" hint="It works once, whatever you choose here." className="max-w-56">
              {(wiring) => (
                <select {...wiring} name="hours" defaultValue="1" className="field">
                  <option value="1">1 hour</option>
                  <option value="8">8 hours</option>
                  <option value="24">24 hours</option>
                </select>
              )}
            </Field>
          </div>
        </details>
        <Button type="submit" look="primary" busy={busy === "issue"}>
          {busy === "issue" ? "Creating the command…" : "Create the command"}
        </Button>
      </Form>
    </div>
  );
}

const STEPS: { state: EnrollmentState; label: string; now: string }[] = [
  { state: "waiting", label: "Command run on the machine", now: "Waiting for you to run the command" },
  { state: "installing", label: "Worker installed", now: "Installing the worker" },
  { state: "enrolled", label: "Connected to the controller", now: "Added. Waiting for its first connection" },
];

function Issued({ issued, pool, onAgain }: { issued: IssuedEnrollment; pool: string; onAgain: () => void }) {
  const { state, machine, removed, lost } = useEnrollment(issued.id);
  const now = useSeconds(state === "waiting" || state === "installing");
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => heading.current?.focus(), []);
  const over = state === "expired" || state === "withdrawn" || removed;
  const reached = state === "connected" ? STEPS.length : STEPS.findIndex((step) => step.state === state);
  const left = Math.max(0, issued.expires_ms - now);

  return (
    <div className="max-w-3xl space-y-8">
      <section aria-labelledby="run-it">
        <h2 id="run-it" ref={heading} tabIndex={-1} className="text-lead outline-none">
          {over ? "The command no longer works" : state === "connected" ? "The machine is added" : "Run this on the machine"}
        </h2>
        {over || state === "connected" ? null : (
          <>
            <p className="mt-1 max-w-prose text-quiet">
              It works once, for pool {pool}, and holds a secret: whoever runs it adds a machine that gets this pool's source code and secrets. It is shown only now, and not kept here.
            </p>
            <pre tabIndex={0} role="region" aria-label="Command that adds the worker" className="mt-3 max-h-64 overflow-auto rounded-panel bg-surface p-3 font-mono text-small break-all whitespace-pre-wrap">
              {issued.command}
            </pre>
            <div className="mt-3">
              <Copy text={issued.command} what="the command" />
            </div>
            <p className="mt-3 max-w-prose text-small text-quiet">
              It needs Linux with systemd, and root. It downloads the installer from this controller, checks it, and changes nothing if the machine is not fit.
            </p>
            <InSteps issued={issued} />
          </>
        )}
      </section>

      <section aria-labelledby="progress">
        <h2 id="progress" className="text-lead">
          Progress
        </h2>
        {over ? (
          <p className="mt-2">{removed ? "The worker was added and has been removed again." : `The command ${state === "expired" ? "expired without being used" : "was withdrawn"}. No machine was added.`}</p>
        ) : (
          <ol className="mt-3 space-y-2">
            {STEPS.map((step, i) => (
              <li key={step.state} className={`flex items-start gap-2 ${i > reached ? "text-quiet" : ""}`} aria-current={i === reached ? "step" : undefined}>
                <StateMark state={i < reached ? "passed" : i === reached ? "running" : "pending"} className="mt-1 size-4" />
                <span>
                  {i === reached ? step.now : step.label}
                  <span className="sr-only">{i < reached ? " (done)" : i > reached ? " (not yet)" : ""}</span>
                  {i === reached && state === "waiting" ? <span className="text-quiet" suppressHydrationWarning> · expires in {left > HOUR ? duration(left) : `${Math.ceil(left / 60_000)} min`}</span> : null}
                </span>
              </li>
            ))}
          </ol>
        )}
        {lost ? <p role="status" className="mt-2 text-warn">The controller does not answer. Retrying; the machine goes on without this page.</p> : null}
        {machine && state === "connected" ? (
          <div className="mt-4 rounded-panel border border-edge p-4">
            <p className="flex items-center gap-2">
              <StateMark state={machine.ready ? "passed" : "infra_failed"} />
              <strong>{machine.name}</strong> {machine.ready ? "is ready for jobs." : "is connected, but cannot run jobs."}
            </p>
            {machine.ready ? null : <p className="mt-1">The reason is on the machine: systemctl status sentinel-worker</p>}
            <p className="mt-1 text-quiet">
              {machine.source ? `It connects from ${machine.source}. ` : ""}
              {[machine.arch, cores(machine.host.reported.cpu_millis), `${bytes(machine.host.reported.memory_bytes)} of memory`].join(", ")}. If you do not know this machine, remove it at once.
            </p>
            <div className="mt-3 flex flex-wrap items-center gap-4">
              <Link href={workerHref(machine.id)} className={buttonLook()}>
                Open {machine.name}
              </Link>
              <RemoveWorker id={machine.id} name={machine.name} jobs={null} />
            </div>
          </div>
        ) : null}
      </section>
      <Button onClick={onAgain}>{state === "connected" ? "Add another worker" : over ? "Create a new command" : "Start over"}</Button>
    </div>
  );
}

/** For people who want to read the installer before it runs, or to keep the secret out of the shell's history. */
function InSteps({ issued: { secret, script } }: { issued: IssuedEnrollment }) {
  const commands = `curl -fsSL ${script.url} -o install.sh\necho "${script.sha256}  install.sh" | sha256sum -c\nsudo sh install.sh install < enrollment\nrm enrollment`;
  function download() {
    const url = URL.createObjectURL(new Blob([`${secret}\n`], { type: "text/plain" }));
    Object.assign(document.createElement("a"), { href: url, download: "enrollment" }).click();
    // The browser reads the address after the click returns.
    setTimeout(() => URL.revokeObjectURL(url), 60_000);
  }
  return (
    <details className="mt-3">
      <summary className="min-h-8 py-1 font-semibold">Do it in steps instead</summary>
      <div className="mt-1 space-y-3">
        <p className="max-w-prose">Save the secret as a file and put it on the machine. Then run these there, and read install.sh before the third if you like.</p>
        <Button onClick={download}>Save the secret as a file</Button>
        <pre tabIndex={0} role="region" aria-label="Commands for the steps" className="overflow-auto rounded-panel bg-surface p-3 font-mono text-small break-all whitespace-pre-wrap">
          {commands}
        </pre>
      </div>
    </details>
  );
}

/** Follows one enrollment until it can change no more. */
function useEnrollment(id: string) {
  const router = useRouter();
  const [found, setFound] = useState<EnrollmentDetail | null>(null);
  const [lost, setLost] = useState(false);
  useEffect(() => {
    const stop = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    let last: string | undefined;
    const look = async () => {
      if (document.visibilityState === "visible") {
        const result = await get<EnrollmentDetail>(`/api/v1/admin/worker-enrollments/${id}`, stop.signal).catch(() => null);
        if (!result) return;
        setLost(!result.ok);
        if (result.ok) {
          const { state, machine } = result.value;
          setFound(result.value);
          if (last && last !== state) say(state === "connected" ? `${machine?.name ?? "The worker"} is connected.` : (STEPS.find((step) => step.state === state)?.now ?? `The command is ${state}.`));
          // The rest of the page lists the commands that are not used yet.
          if (last && last !== state) router.refresh();
          last = state;
          if ((result.value.worker && !machine) || state === "expired" || state === "withdrawn" || (state === "connected" && machine?.ready)) return;
        }
      }
      timer = setTimeout(look, EVERY_MS);
    };
    void look();
    return () => {
      stop.abort();
      clearTimeout(timer);
    };
  }, [id, router]);
  return { state: found?.state ?? "waiting", machine: found?.machine ?? null, removed: Boolean(found?.worker && !found.machine), lost };
}

/** Commands that were given out and not used yet: each is a way in, so each can be closed. */
export function Unused({ enrollments, pools }: { enrollments: Enrollment[]; pools: Pool[] }) {
  const { busy, press } = useChange();
  const now = useSeconds(false);
  return (
    <ul className="border-t border-edge">
      {enrollments.map(({ id, pool, expires_ms }) => (
        <li key={id} className="flex flex-wrap items-center justify-between gap-x-6 gap-y-1 border-b border-line py-1.5">
          <span suppressHydrationWarning>
            <code className="font-mono text-small">{shortId(id)}</code> for pool {pools.find((each) => each.id === pool)?.name ?? "unknown"}, expires in {duration(Math.min(DAY, Math.max(0, expires_ms - now)))}
          </span>
          <Button
            busy={busy === id}
            onClick={() => press(id, `/api/v1/admin/worker-enrollments/${id}`, { method: "DELETE" }, "The command no longer works.", "The command still works.")}
          >
            Withdraw<span className="sr-only"> {shortId(id)}</span>
          </Button>
        </li>
      ))}
    </ul>
  );
}
