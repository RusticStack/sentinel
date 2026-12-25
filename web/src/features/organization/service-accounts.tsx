"use client";
import { useRouter } from "next/navigation";
import { lazy, type SubmitEvent, Suspense, useState } from "react";
import type { Grant } from "@/api/administration";
import { shortId, utc } from "@/lib/format";
import { serviceAccountHref } from "@/lib/places";
import { Button } from "@/ui/button";
import { Field } from "@/ui/field";
import { useProblems } from "@/ui/problems";
import { Checks, Choices, Form } from "@/ui/form-parts";
import { ShowOnce } from "@/ui/show-once";
import { Actions, Cell, Name, Row, Table } from "@/ui/table";
import { Ago } from "@/ui/time";
import { useChange, why } from "@/ui/use-change";
import { useAccessChange } from "./reason";
import { ROLES } from "./words";

const Confirm = lazy(() => import("@/ui/confirm"));

export function CreateServiceAccount({ slug }: { slug: string }) {
  const router = useRouter();
  const { busy, send } = useAccessChange();
  const { form, problems, show } = useProblems<"name">();

  async function submit(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    const name = String(data.get("name")).trim();
    if (!show(name ? {} : { name: "Enter a name." })) return;
    const result = await send<{ user: string }>("create", `/api/v1/tenants/${encodeURIComponent(slug)}/service-accounts`, { body: { name, role: data.get("role") } }, `${name} is created.`);
    if (result.ok) router.push(serviceAccountHref(slug, result.value.user));
    else show({ form: why(result.error) });
  }

  return (
    <Form ref={form} label="Create a service account" onSubmit={submit} error={problems.form}>
      <Field label="Name" hint="What it is for, such as release-bot." error={problems.name} className="max-w-sm">
        {(wiring) => <input {...wiring} name="name" autoComplete="off" maxLength={128} className="field" />}
      </Field>
      <Choices legend="Role" name="role" options={ROLES.filter(({ value }) => value !== "admin")} chosen="operator" />
      <Button type="submit" busy={busy === "create"}>
        {busy === "create" ? "Creating…" : "Create service account"}
      </Button>
    </Form>
  );
}

const SCOPES = [
  { value: "runs:read", label: "See runs" },
  { value: "runs:write", label: "Start and cancel runs" },
  { value: "logs:read", label: "Read logs" },
  { value: "artifacts:read", label: "Download artifacts" },
  { value: "artifacts:write", label: "Store artifacts" },
  { value: "cache:read", label: "See cache use" },
  { value: "secrets:metadata", label: "See the names of secrets" },
  { value: "secrets:write", label: "Set secrets" },
];
const DAY = 86_400_000;

export function IssueToken({ slug, user, account, repositories }: { slug: string; user: string; account: string; repositories: string[] }) {
  const { busy, send } = useAccessChange();
  const { form, problems, show } = useProblems<"name" | "scope">();
  const [token, setToken] = useState<{ secret: string; until: number } | null>(null);

  async function submit(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    const target = event.currentTarget;
    const data = new FormData(target);
    const name = String(data.get("name")).trim();
    const scope = data.getAll("scope").join(" ");
    if (!show({ ...(name ? null : { name: "Enter a name, so that you know later which one to revoke." }), ...(scope ? null : { scope: "Choose what the token may do." }) })) return;
    const repo = String(data.get("repo"));
    const result = await send<{ refresh_token: string; expires_ms: number }>("issue", `/api/v1/tenants/${encodeURIComponent(slug)}/service-accounts/${user}/grants`, {
      body: { name, scope, expires_in_ms: Number(data.get("days")) * DAY, ...(repo ? { repo } : null) },
    });
    if (!result.ok) return show({ form: why(result.error) });
    setToken({ secret: result.value.refresh_token, until: result.value.expires_ms });
    target.reset();
  }

  return (
    <>
      <Form ref={form} label="Issue a token" onSubmit={submit} error={problems.form}>
        <div className="grid max-w-2xl gap-4 sm:grid-cols-3">
          <Field label="Name" hint="Where it is used." error={problems.name}>
            {(wiring) => <input {...wiring} name="name" autoComplete="off" maxLength={128} className="field" />}
          </Field>
          <Field label="For">
            {(wiring) => (
              <select {...wiring} name="repo" defaultValue="" className="field">
                <option value="">Every repository it is given</option>
                {repositories.map((name) => (
                  <option key={name}>{name}</option>
                ))}
              </select>
            )}
          </Field>
          <Field label="Ends after">
            {(wiring) => (
              <select {...wiring} name="days" defaultValue="30" className="field">
                <option value="1">1 day</option>
                <option value="7">7 days</option>
                <option value="30">30 days</option>
                <option value="90">90 days</option>
              </select>
            )}
          </Field>
        </div>
        <Checks id="scopes" legend="It may" name="scope" options={SCOPES} checked={["runs:read", "runs:write", "logs:read"]} error={problems.scope} />
        <Button type="submit" look="primary" busy={busy === "issue"}>
          {busy === "issue" ? "Issuing…" : "Issue token"}
        </Button>
      </Form>
      {token ? (
        <ShowOnce
          title={`Token for ${account}`}
          lead={`It is shown only now, and works until ${utc(token.until)}. Put the file on the machine and run there: sentinel auth login --grant-file sentinel.token. That uses it up, so the file can go afterwards.`}
          secrets={[token.secret]}
          file="sentinel.token"
          onDone={() => setToken(null)}
        />
      ) : null}
    </>
  );
}

export function Tokens({ account, grants, repositories }: { account: string; grants: Grant[]; /** Names by ID. */ repositories: Record<string, string> }) {
  const { send } = useChange();
  const [revoking, setRevoking] = useState<Grant | null>(null);
  const nameOf = (grant: Grant) => grant.name ?? shortId(grant.id);
  return (
    <>
      <Table caption={`Tokens of ${account}`} columns={["Name", "May", "For", "Last used", "Ends", { label: "Actions", silent: true }]}>
        {grants.map((grant) => (
          <Row key={grant.id}>
            <Name>
              {nameOf(grant)}
              {grant.revoked ? <span className="font-normal text-quiet"> (revoked)</span> : null}
            </Name>
            <Cell label="May">{grant.scope.split(" ").map((scope) => SCOPES.find(({ value }) => value === scope)?.label ?? scope).join(", ")}</Cell>
            <Cell label="For">{grant.repo ? (repositories[grant.repo] ?? shortId(grant.repo)) : "Every repository it is given"}</Cell>
            <Cell label="Last used">{grant.last_used_ms ? <Ago ms={grant.last_used_ms} /> : "Never"}</Cell>
            <Cell label="Ends">
              <time dateTime={new Date(grant.expires_ms).toISOString()}>{utc(grant.expires_ms)}</time>
            </Cell>
            <Actions>
              {grant.revoked ? null : (
                <Button onClick={() => setRevoking(grant)}>
                  Revoke<span className="sr-only"> {nameOf(grant)}</span>
                </Button>
              )}
            </Actions>
          </Row>
        ))}
      </Table>
      <Suspense fallback={null}>
        {revoking ? (
          <Confirm
            title={`Revoke ${nameOf(revoking)}?`}
            action="Revoke token"
            onConfirm={async () => {
              const result = await send("revoke", `/api/v1/grants/${revoking.id}`, { method: "DELETE" }, `${nameOf(revoking)} no longer works.`);
              return result.ok ? null : why(result.error);
            }}
            onClose={() => setRevoking(null)}
          >
            <p>Whatever uses it loses access at once. This cannot be undone: the machine needs a new token.</p>
          </Confirm>
        ) : null}
      </Suspense>
    </>
  );
}
