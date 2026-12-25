"use client";
import { lazy, type SubmitEvent, Suspense, useState } from "react";
import type { Pool } from "@/api/administration";
import { Button } from "@/ui/button";
import { Field } from "@/ui/field";
import { useProblems } from "@/ui/problems";
import { Choices, Form } from "@/ui/form-parts";
import { useChange, why } from "@/ui/use-change";

const Confirm = lazy(() => import("@/ui/confirm"));
const SLUG = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;

export function PoolUsers({ pool }: { pool: Pool }) {
  const { busy, send } = useChange();
  const { form, problems, show } = useProblems<"slug">();
  const [ending, setEnding] = useState<string | null>(null);
  const pathOf = (slug: string) => `/api/v1/admin/pools/${pool.id}/grants/${encodeURIComponent(slug)}`;

  async function submit(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    const target = event.currentTarget;
    const slug = String(new FormData(target).get("slug")).trim();
    if (!show(SLUG.test(slug) ? {} : { slug: slug ? "This is not the name of an organization." : "Enter the name of an organization." })) return;
    const result = await send("grant", pathOf(slug), { method: "PUT" }, `${slug} may use ${pool.name}.`);
    if (result.ok) return target.reset();
    show({ slug: result.error.status === 404 ? "There is no active organization with this name." : why(result.error) });
  }

  return (
    <div className="space-y-2">
      {pool.grants.length ? (
        <ul className="space-y-1">
          {pool.grants.map((slug) => (
            <li key={slug} className="flex max-w-sm items-center justify-between gap-3">
              <span className="min-w-0 break-all">{slug}</span>
              <button type="button" className="min-h-6 shrink-0 underline" onClick={() => setEnding(slug)}>
                Withdraw<span className="sr-only"> {pool.name} from {slug}</span>
              </button>
            </li>
          ))}
        </ul>
      ) : (
        <p>Nobody yet, so its workers get no jobs.</p>
      )}
      <form ref={form} noValidate onSubmit={submit} aria-label={`Let an organization use ${pool.name}`} className="flex max-w-sm items-start gap-2">
        <Field label="Let an organization use it" error={problems.slug} className="min-w-0 flex-1">
          {(wiring) => <input {...wiring} name="slug" autoComplete="off" autoCapitalize="none" spellCheck={false} maxLength={63} className="field" />}
        </Field>
        <Button type="submit" busy={busy === "grant"} className="mt-[1.4375rem]">
          Allow
        </Button>
      </form>
      <Suspense fallback={null}>
        {ending ? (
          <Confirm
            title={`Withdraw ${pool.name} from ${ending}?`}
            action="Withdraw"
            onConfirm={async () => {
              const result = await send("withdraw", pathOf(ending), { method: "DELETE" }, `${ending} may no longer use ${pool.name}.`);
              return result.ok ? null : why(result.error);
            }}
            onClose={() => setEnding(null)}
          >
            <p>Its new jobs no longer start there. If it may use no other pool, they wait until it may. Jobs that run already go on.</p>
          </Confirm>
        ) : null}
      </Suspense>
    </div>
  );
}

export function CreatePool() {
  const { busy, send } = useChange();
  const { form, problems, show } = useProblems<"name" | "tenant">();
  const [kind, setKind] = useState("shared");

  async function submit(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    const target = event.currentTarget;
    const data = new FormData(target);
    const [name, tenant] = [String(data.get("name")).trim(), String(data.get("tenant") ?? "").trim()];
    const own = kind === "dedicated";
    if (!show({ ...(name ? null : { name: "Enter a name." }), ...(own && !SLUG.test(tenant) ? { tenant: "Enter the name of the organization." } : null) })) return;
    const result = await send("create", "/api/v1/admin/pools", { body: { name, kind, ...(own ? { tenant } : null) } }, `Pool ${name} is created.`);
    if (result.ok) {
      target.reset();
      return setKind("shared");
    }
    if (result.error.status === 409) show({ name: "There is a pool with this name already." });
    else show(result.error.status === 404 ? { tenant: "There is no active organization with this name." } : { form: why(result.error) });
  }

  return (
    <Form ref={form} label="Create a pool" onSubmit={submit} error={problems.form}>
      <Field label="Name" error={problems.name} className="max-w-sm">
        {(wiring) => <input {...wiring} name="name" autoComplete="off" maxLength={64} className="field" />}
      </Field>
      <Choices
        legend="Who may use it"
        name="kind"
        chosen={kind}
        onChoose={setKind}
        options={[
          { value: "shared", label: "The organizations I allow", hint: "Their jobs run side by side on the same machines, each in its own sandbox." },
          { value: "dedicated", label: "One organization only" },
        ]}
      />
      {kind === "dedicated" ? (
        <Field label="Organization" hint="This cannot be changed later." error={problems.tenant} className="max-w-sm">
          {(wiring) => <input {...wiring} name="tenant" autoComplete="off" autoCapitalize="none" spellCheck={false} maxLength={63} className="field" />}
        </Field>
      ) : null}
      <Button type="submit" busy={busy === "create"}>
        {busy === "create" ? "Creating…" : "Create pool"}
      </Button>
    </Form>
  );
}
