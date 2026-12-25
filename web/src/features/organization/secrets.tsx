"use client";
import { lazy, type SubmitEvent, Suspense, useEffect, useRef, useState } from "react";
import type { AllowedRepositories, Secret, SecretBinding } from "@/api/administration";
import { get } from "@/api/browser";
import type { Loaded } from "@/api/loaded";
import { Button } from "@/ui/button";
import { Field } from "@/ui/field";
import { useProblems } from "@/ui/problems";
import { Form } from "@/ui/form-parts";
import { Load, Skeleton } from "@/ui/load";
import { Actions, Cell, Name, Row, Table } from "@/ui/table";
import { Ago } from "@/ui/time";
import { useChange, why } from "@/ui/use-change";
import { expectedVersion, nameProblem, valueProblem } from "./secret-rules";

const Confirm = lazy(() => import("@/ui/confirm"));

const secretPath = (slug: string, name: string, repo: string | null, rest = "") =>
  `/api/v1/tenants/${encodeURIComponent(slug)}/secrets/${name}${rest}${repo ? `?repo=${encodeURIComponent(repo)}` : ""}`;

/** Names the change, so that a request sent twice is done once. */
const once = (version: number) => ({ "if-match": String(version), "idempotency-key": `web-${crypto.randomUUID()}` });

/** The words for a change that lost to somebody else's; the list behind it is read again by then. */
const MOVED = "Somebody else changed this secret in the meantime. Look at the list again, then repeat this.";

export function SecretTable({ slug, repo, secrets, repositories }: { slug: string; repo: string | null; secrets: Secret[]; repositories: string[] }) {
  const { send } = useChange();
  const [deleting, setDeleting] = useState<Secret | null>(null);
  const [allowing, setAllowing] = useState<string | null>(null);
  return (
    <>
      <Table caption={repo ? `Secrets of ${repo}` : `Secrets of ${slug}`} columns={["Name", "Version", "Changed", { label: "Actions", silent: true }]}>
        {secrets.map((secret) => (
          <Row key={secret.id}>
            <Name>
              <code className="font-mono text-small break-all">{secret.name}</code>
              {secret.active ? null : <span className="block text-small font-normal text-quiet">Deleted. Its value is destroyed.</span>}
            </Name>
            <Cell label="Version">{secret.version}</Cell>
            <Cell label="Changed">
              <Ago ms={secret.updated_ms} />
            </Cell>
            <Actions>
              {secret.active ? (
                <>
                  {repo ? null : (
                    <Button aria-haspopup="dialog" onClick={() => setAllowing(secret.name)}>
                      Repositories<span className="sr-only"> that may use {secret.name}</span>
                    </Button>
                  )}
                  <Button onClick={() => setDeleting(secret)}>
                    Delete<span className="sr-only"> {secret.name}</span>
                  </Button>
                </>
              ) : null}
            </Actions>
          </Row>
        ))}
      </Table>
      <Suspense fallback={null}>
        {deleting ? (
          <Confirm
            title={`Delete ${deleting.name}?`}
            action="Delete secret"
            onConfirm={async () => {
              const result = await send("delete", secretPath(slug, deleting.name, repo), { method: "DELETE", headers: once(deleting.version) }, `${deleting.name} is deleted.`);
              return result.ok ? null : result.error.status === 409 ? MOVED : why(result.error);
            }}
            onClose={() => setDeleting(null)}
          >
            <p>
              Every version of its value is destroyed and cannot be brought back. Jobs that ask for it fail from now on.
              {repo ? "" : " So do the jobs of every repository that may use it."}
            </p>
          </Confirm>
        ) : null}
      </Suspense>
      {allowing ? <Allowed slug={slug} name={allowing} repositories={repositories} onClose={() => setAllowing(null)} /> : null}
    </>
  );
}

/** Which repositories may use a secret of the whole organization. */
function Allowed({ slug, name, repositories, onClose }: { slug: string; name: string; repositories: string[]; onClose: () => void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const { busy, press } = useChange();
  const [allowed, setAllowed] = useState<Loaded<AllowedRepositories> | null>(null);
  const [asked, setAsked] = useState(0);
  useEffect(() => dialog.current?.showModal(), []);
  useEffect(() => {
    const stop = new AbortController();
    get<AllowedRepositories>(secretPath(slug, name, null, "/allow"), stop.signal).then(setAllowed, () => {});
    return () => stop.abort();
  }, [slug, name, asked]);

  async function change(repo: string, allow: boolean) {
    await press(
      repo,
      secretPath(slug, name, repo, "/allow"),
      { method: allow ? "PUT" : "DELETE" },
      allow ? `${repo} may use ${name}. Connect it to a job there.` : `${repo} may no longer use ${name}.`,
      allow ? `${repo} may still not use ${name}.` : `${repo} may still use ${name}.`,
    );
    setAsked((n) => n + 1);
  }

  return (
    <dialog
      ref={dialog}
      onClose={onClose}
      aria-labelledby="allowed-title"
      className="m-auto w-[min(32rem,calc(100%-2rem))] rounded-panel border border-edge bg-ground p-5 text-ink"
    >
      <h2 id="allowed-title" className="text-lead break-words">
        Repositories that may use {name}
      </h2>
      <p className="mt-2 text-quiet">Whoever can change a pipeline there can use the secret. Taking a repository off the list also removes its connections to jobs.</p>
      <div className="mt-4">
        {allowed ? (
          <Load of={allowed} what="which repositories may use it" onRetry={() => setAsked((n) => n + 1)}>
            {({ repos, next }) => {
              const has = new Set(repos.map((repo) => repo.name));
              const all = [...new Set([...repos.map((repo) => repo.name), ...repositories])].sort();
              return (
                <>
                  <ul className="max-h-80 overflow-auto border-y border-line">
                    {all.map((repo) => (
                      <li key={repo} className="flex items-center justify-between gap-4 border-line py-1.5 not-first:border-t">
                        <span className="min-w-0 break-all">
                          {repo} <span className="text-quiet">{has.has(repo) ? "may use it" : ""}</span>
                        </span>
                        <Button busy={busy === repo} onClick={() => change(repo, !has.has(repo))}>
                          {has.has(repo) ? "Take off" : "Allow"}
                          <span className="sr-only"> {repo}</span>
                        </Button>
                      </li>
                    ))}
                  </ul>
                  {next ? <p className="mt-2 text-quiet">More than 100 repositories may use it. The command line lists all: sentinel secret allowed.</p> : null}
                </>
              );
            }}
          </Load>
        ) : (
          <Skeleton className="h-32" label="Reading which repositories may use it" />
        )}
      </div>
      <div className="mt-5 flex justify-end">
        <Button onClick={() => dialog.current?.close()}>Close</Button>
      </div>
    </dialog>
  );
}

export function SetSecret({ slug, repo, existing }: { slug: string; repo: string | null; existing: Secret[] }) {
  const { busy, send } = useChange();
  const { form, problems, show } = useProblems<"name" | "value">();
  const [name, setName] = useState("");
  const version = expectedVersion(name, existing);

  async function submit(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    const field = event.currentTarget.elements.namedItem("value") as HTMLTextAreaElement;
    const [wrongName, wrongValue] = [nameProblem(name), valueProblem(field.value)];
    if (!show({ ...(wrongName ? { name: wrongName } : null), ...(wrongValue ? { value: wrongValue } : null) })) return;
    const result = await send("set", secretPath(slug, name, repo), { method: "PUT", raw: field.value, headers: once(version) }, `${name} is ${version ? "replaced" : "set"}.`);
    if (!result.ok) return show(result.error.status === 409 ? { name: MOVED } : { form: why(result.error) });
    field.value = "";
    setName("");
  }

  return (
    <Form ref={form} label="Set a secret" onSubmit={submit} error={problems.form}>
      <Field label="Name" hint="What the pipeline calls it, such as DEPLOY_TOKEN." error={problems.name} className="max-w-md">
        {(wiring) => (
          <input
            {...wiring}
            name="name"
            value={name}
            onChange={(event) => setName(event.target.value.toUpperCase())}
            autoComplete="off"
            autoCapitalize="characters"
            spellCheck={false}
            maxLength={64}
            className="field font-mono"
          />
        )}
      </Field>
      <Field label="Value" hint="Stored exactly as it is here, line breaks included." error={problems.value} className="max-w-2xl">
        {(wiring) => <textarea {...wiring} name="value" rows={4} autoComplete="off" autoCapitalize="none" spellCheck={false} className="field font-mono" />}
      </Field>
      {version ? (
        <p className="text-warn">
          {name} exists. This replaces its value for every job that starts from now on.
        </p>
      ) : null}
      <Button type="submit" look="primary" busy={busy === "set"}>
        {busy === "set" ? "Storing…" : version ? "Replace value" : "Set secret"}
      </Button>
    </Form>
  );
}

const ID = /^[a-z0-9][a-z0-9_-]{0,63}$/;

export function Bindings({ slug, repo, bindings, own, shared }: { slug: string; repo: string; bindings: SecretBinding[]; own: Secret[]; /** Null when the reader may not list them. */ shared: Secret[] | null }) {
  const { busy, send, press } = useChange();
  const { form, problems, show } = useProblems<"secret" | "job" | "step">();
  const pathOf = (name: string, job: string, step: string) =>
    `/api/v1/tenants/${encodeURIComponent(slug)}/secret-bindings/${name}?${new URLSearchParams({ repo, ...(job ? { job } : null), ...(step ? { step } : null) })}`;
  const from = (binding: SecretBinding) => (own.some(({ id }) => id === binding.secret) ? repo : "the whole organization");

  async function submit(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    const target = event.currentTarget;
    const data = new FormData(target);
    const [scope, name = ""] = String(data.get("secret") ?? "").split(" ");
    const [job, step] = [String(data.get("job")).trim(), String(data.get("step")).trim()];
    const wrong = {
      ...(name ? null : { secret: "Choose a secret." }),
      ...(job && !ID.test(job) ? { job: "This is not a job's name." } : !job && step ? { job: "Name the job this step belongs to." } : null),
      ...(step && !ID.test(step) ? { step: "This is not a step's ID." } : null),
    };
    if (!show(wrong)) return;
    const tenant = scope === "shared";
    // A repository's own secret is meant even where the organization has one of the same name.
    const body = tenant ? { from_tenant: true } : { override_tenant: true };
    const result = await send("bind", pathOf(name, job, step), { method: "PUT", body }, `${name} is connected.`);
    if (result.ok) return target.reset();
    if (tenant && result.error.status === 404) show({ secret: `${repo} may not use this secret yet. Allow it first.` });
    else if (tenant && result.error.status === 409) show({ secret: `${repo} has a secret of its own with this name. Choose that one, or delete it first.` });
    else show({ form: why(result.error) });
  }

  return (
    <>
      {bindings.length ? (
        <Table caption={`Connections of secrets to jobs of ${repo}`} columns={["Secret", "Job", "Step", "Value from", { label: "Actions", silent: true }]}>
          {bindings.map((binding) => {
            const { name, job, step } = binding;
            const key = `${name} ${job} ${step}`;
            return (
              <Row key={key}>
                <Name>
                  <code className="font-mono text-small break-all">{name}</code>
                </Name>
                <Cell label="Job">{job || <span className="text-quiet">every job</span>}</Cell>
                <Cell label="Step">{step || <span className="text-quiet">every step</span>}</Cell>
                <Cell label="Value from">{from(binding)}</Cell>
                <Actions>
                  <Button
                    busy={busy === key}
                    onClick={() => press(key, pathOf(name, job, step), { method: "DELETE" }, `${name} is disconnected. The secret itself stays.`, `${name} is still connected.`)}
                  >
                    Disconnect
                    <span className="sr-only">
                      {" "}
                      {name} from {job || "every job"}
                    </span>
                  </Button>
                </Actions>
              </Row>
            );
          })}
        </Table>
      ) : (
        <p className="text-quiet">No secret is connected to a job here.</p>
      )}
      {own.length || shared?.length ? (
        <div className="mt-6 max-w-2xl">
          <h3 className="mb-3 font-semibold">Connect a secret</h3>
          <Form ref={form} label="Connect a secret to jobs" onSubmit={submit} error={problems.form}>
            <div className="grid gap-4 sm:grid-cols-3">
              <Field label="Secret" error={problems.secret}>
                {(wiring) => (
                  <select {...wiring} name="secret" defaultValue="" className="field">
                    <option value="" disabled>
                      Choose one
                    </option>
                    {own.length ? (
                      <optgroup label={`Of ${repo}`}>
                        {own.map(({ id, name }) => (
                          <option key={id} value={`own ${name}`}>
                            {name}
                          </option>
                        ))}
                      </optgroup>
                    ) : null}
                    {shared?.length ? (
                      <optgroup label="Of the whole organization">
                        {shared.map(({ id, name }) => (
                          <option key={id} value={`shared ${name}`}>
                            {name}
                          </option>
                        ))}
                      </optgroup>
                    ) : null}
                  </select>
                )}
              </Field>
              <Field label="Job" hint="Empty: every job that asks for it." error={problems.job}>
                {(wiring) => <input {...wiring} name="job" autoComplete="off" autoCapitalize="none" spellCheck={false} className="field" />}
              </Field>
              <Field label="Step" hint="Empty: every step of the job." error={problems.step}>
                {(wiring) => <input {...wiring} name="step" autoComplete="off" autoCapitalize="none" spellCheck={false} className="field" />}
              </Field>
            </div>
            <Button type="submit" busy={busy === "bind"}>
              {busy === "bind" ? "Connecting…" : "Connect"}
            </Button>
          </Form>
        </div>
      ) : null}
    </>
  );
}
