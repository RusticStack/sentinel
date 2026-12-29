"use client";
import { lazy, type ReactNode, Suspense, useEffect, useRef, useState } from "react";
import type { Enrollment, IssuedEnrollment, JobNetwork, Pool, WorkerSetup } from "@/api/administration";
import { BusyButton } from "@/components/form/busy-button";
import { Choices } from "@/components/form/choices";
import { Field } from "@/components/form/field";
import { FormProblem } from "@/components/form/form-problem";
import { useChange, why } from "@/components/form/use-change";
import { type Problems, useForm } from "@/components/form/use-form";
import { sentence } from "@/components/page/load";
import { PageHead } from "@/components/page/page-head";
import { Ago } from "@/components/time/elapsed";
import { Input } from "@/components/ui/input";
import { NativeSelect } from "@/components/ui/native-select";
import { listed } from "@/features/runs/names";
import { DAY } from "@/lib/amounts";
import { useNow } from "@/lib/clock";
import { duration } from "@/lib/format";
import { now } from "@/lib/now";
import { cn } from "@/lib/utils";
import { Address } from "./command";
import { FIELDS, textsOf } from "./limits";
import { readPolicy } from "./policy";

const load = () => import("./issued");
/** What comes after the form. It is fetched while the form is filled in. */
const Issued = lazy(load);

const HOUR = 3_600_000;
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
  return issued ? (
    <Suspense fallback={null}>
      <Issued key={issued.of.id} issued={issued.of} network={issued.network} at={issued.at} address={props.setup.address ?? null} onAgain={() => setIssued(null)} />
    </Suspense>
  ) : (
    <Terms {...props} onIssued={(of, network) => setIssued({ of, network, at: now() })} />
  );
}

function Terms({ setup, wanted, pools, organizations, unused, children, onIssued }: AddProps & { onIssued: (issued: IssuedEnrollment, network: JobNetwork) => void }) {
  const { send } = useChange();
  const { form, problems, busy } = useForm(submit);
  useEffect(() => void load().catch(() => {}), []);
  const [options, setOptions] = useState(false);
  // Neither answer is harmless, so nobody gets one without having seen it: without the network builds wait for ever,
  // with it any code that runs can talk to the outside.
  const [network, setNetwork] = useState<JobNetwork | "">(wanted ? "egress" : "");
  const [exposed, setExposed] = useState(false);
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
    // The command is shown once, so what shows it has to be here before it is made.
    if (!(await load().catch(() => null))) return { form: "Part of this page could not be loaded. Load it again; no command was made." };
    const pool = first ? await makePool() : { id: values.pool ?? pools[0]!.id };
    if ("problem" in pool) return { form: pool.problem };
    const result = await send<IssuedEnrollment>("issue", "/api/v1/admin/worker-enrollments", { body: { pool: pool.id, ...(name ? { name } : null), lifetime_ms: Number(values.hours) * HOUR, job_network: network, exposed, ...policy } });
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
          <Choices
            legend="Can other people get root on this machine?"
            name="exposed"
            chosen={exposed ? "yes" : "no"}
            onChoose={(value) => setExposed(value === "yes")}
            options={[
              { value: "no", label: "No", hint: "Caches stay ready there between jobs, which is fastest." },
              { value: "yes", label: "Yes", hint: "Nothing readable stays there between jobs. Jobs with caches start slower. Root still sees everything of a job while it runs." },
            ]}
          />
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
