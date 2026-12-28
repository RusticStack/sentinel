"use client";
import { type ComponentProps, useEffect, useState } from "react";
import type { PlatformTenants, Pool } from "@/api/administration";
import { get } from "@/api/browser";
import { BusyButton } from "@/components/form/busy-button";
import { Choices } from "@/components/form/choices";
import { Field } from "@/components/form/field";
import { FormProblem } from "@/components/form/form-problem";
import { useChange, why } from "@/components/form/use-change";
import { type Problems, useForm } from "@/components/form/use-form";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { NativeSelect } from "@/components/ui/native-select";
import { slugProblem } from "@/lib/fields";

/** The names there are; null while they are read, and where there are too many for a list. */
function useOrganizations(): string[] | null {
  const [names, setNames] = useState<string[] | null>(null);
  useEffect(() => {
    void get<PlatformTenants>("/api/v1/admin/tenants?limit=100").then((found) => {
      if (found.ok && !found.value.next) setNames(found.value.tenants.filter(({ active }) => active).map(({ slug }) => slug));
    });
  }, []);
  return names;
}

/** An organization to choose, or to type where the list is not there. */
function OrganizationInput({ names, without = [], ...props }: { names: string[] | null; without?: string[]; name: string } & Pick<ComponentProps<"input">, "id" | "aria-describedby" | "aria-invalid">) {
  if (!names) return <Input {...props} autoComplete="off" autoCapitalize="none" spellCheck={false} maxLength={63} />;
  return (
    <NativeSelect {...props} defaultValue="" className="w-full">
      <option value="">Choose one</option>
      {names
        .filter((name) => !without.includes(name))
        .map((name) => (
          <option key={name}>{name}</option>
        ))}
    </NativeSelect>
  );
}

const UNKNOWN = "There is no active organization with this name.";

export function UsersDialog({ pool, onClose }: { pool: Pool; onClose: () => void }) {
  const { busy, send } = useChange();
  const names = useOrganizations();
  const [problem, setProblem] = useState<string | null>(null);
  const pathOf = (slug: string) => `/api/v1/admin/pools/${pool.id}/grants/${encodeURIComponent(slug)}`;
  const { form, problems } = useForm(async (values, target): Promise<Problems | void> => {
    const slug = (values.slug ?? "").trim();
    if (slugProblem(slug)) return { slug: slug ? "This is not the name of an organization." : "Choose an organization." };
    const result = await send("grant", pathOf(slug), { method: "PUT" }, `${slug} may use ${pool.name}.`);
    if (result.ok) return target.reset();
    return { slug: result.error.status === 404 ? UNKNOWN : why(result.error) };
  });
  async function withdraw(slug: string) {
    setProblem(null);
    const result = await send(slug, pathOf(slug), { method: "DELETE" }, { text: `${slug} may no longer use ${pool.name}.`, undo: () => void send(slug, pathOf(slug), { method: "PUT" }, `${slug} may use ${pool.name} again.`) });
    if (!result.ok) setProblem(why(result.error));
  }
  return (
    <Dialog open onOpenChange={(open) => open || onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Who may use {pool.name}</DialogTitle>
          <DialogDescription>Their jobs run side by side on its workers, each in its own sandbox.</DialogDescription>
        </DialogHeader>
        {pool.grants.length ? (
          <ul aria-label={`Organizations that may use ${pool.name}`} className="max-h-60 divide-y overflow-y-auto rounded-md border">
            {pool.grants.map((slug) => (
              <li key={slug} className="flex items-center justify-between gap-3 py-1 pr-1 pl-3">
                <span className="min-w-0 truncate">{slug}</span>
                <BusyButton size="sm" variant="ghost" busy={busy === slug} onClick={() => withdraw(slug)}>
                  Withdraw<span className="sr-only"> {pool.name} from {slug}</span>
                </BusyButton>
              </li>
            ))}
          </ul>
        ) : (
          <p className="text-warn">Nobody yet, so its workers get no jobs.</p>
        )}
        <form {...form} aria-label={`Let an organization use ${pool.name}`} className="flex items-start gap-2">
          <Field label="Let another one use it" error={problems.slug} className="min-w-0 flex-1">
            {(wiring) => <OrganizationInput key={pool.grants.length} {...wiring} name="slug" names={names} without={pool.grants} />}
          </Field>
          <BusyButton type="submit" busy={busy === "grant"} className="mt-[1.625rem]">
            Allow
          </BusyButton>
        </form>
        <p className="text-xs text-muted-foreground">Withdrawing keeps new jobs of that organization away. If it may use no other pool, they wait. Jobs that run already go on.</p>
        <FormProblem>{problem}</FormProblem>
        <DialogFooter>
          <Button onClick={onClose}>Close</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export function CreateDialog({ onClose }: { onClose: () => void }) {
  const { busy, send } = useChange();
  const names = useOrganizations();
  const [kind, setKind] = useState("shared");
  const { form, problems } = useForm(async (values): Promise<Problems | void> => {
    const [name, tenant] = [(values.name ?? "").trim(), (values.tenant ?? "").trim()];
    const own = kind === "dedicated";
    const unnamed = own && slugProblem(tenant) !== null;
    if (!name || unnamed) return { name: name ? null : "Enter a name.", tenant: unnamed ? "Choose the organization." : null };
    const result = await send("create", "/api/v1/admin/pools", { body: { name, kind, ...(own ? { tenant } : null) } }, `Pool ${name} is created.`);
    if (result.ok) return onClose();
    if (result.error.status === 409) return { name: "There is a pool with this name already." };
    return result.error.status === 404 ? { tenant: UNKNOWN } : { form: why(result.error) };
  });
  return (
    <Dialog open onOpenChange={(open) => open || onClose()}>
      <DialogContent>
        <form {...form} className="flex flex-col gap-4">
          <DialogHeader>
            <DialogTitle>Create a pool</DialogTitle>
            <DialogDescription>Workers are added to a pool, and it decides whose jobs they run.</DialogDescription>
          </DialogHeader>
          <Field label="Name" error={problems.name}>
            {(wiring) => <Input {...wiring} name="name" autoComplete="off" maxLength={64} />}
          </Field>
          <Choices
            legend="Who may use it"
            name="kind"
            chosen={kind}
            onChoose={setKind}
            options={[
              { value: "shared", label: "The organizations I allow", hint: "Their jobs run side by side on the same machines, each in its own sandbox." },
              { value: "dedicated", label: "One organization only", hint: "This cannot be changed later." },
            ]}
          />
          {kind === "dedicated" ? (
            <Field label="Organization" error={problems.tenant}>
              {(wiring) => <OrganizationInput {...wiring} name="tenant" names={names} />}
            </Field>
          ) : null}
          <FormProblem>{problems.form}</FormProblem>
          <DialogFooter>
            <Button onClick={onClose}>Cancel</Button>
            <BusyButton type="submit" variant="primary" busy={busy === "create"}>
              {busy === "create" ? "Creating…" : "Create pool"}
            </BusyButton>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
