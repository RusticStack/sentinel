"use client";
import { type ComponentProps, useEffect, useState } from "react";
import type { Hosts, PlatformTenants, Pool, Share } from "@/api/administration";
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
import { InputGroup, InputGroupInput } from "@/components/ui/input-group";
import { NativeSelect } from "@/components/ui/native-select";
import { Skeleton } from "@/components/ui/skeleton";
import { slugProblem } from "@/lib/fields";
import { evenly, leftOf, PARTS, type Room, readShare, roomWords, shareWords, smallest, startOf } from "./shares";

/** The names there are, or null where there are too many for a list. Undefined until it is known which. */
type Names = string[] | null | undefined;
function useOrganizations(): Names {
  const [names, setNames] = useState<Names>();
  useEffect(() => {
    void get<PlatformTenants>("/api/v1/admin/tenants?limit=100").then((found) => {
      setNames(found.ok && !found.value.next ? found.value.tenants.filter(({ active }) => active).map(({ slug }) => slug) : null);
    });
  }, []);
  return names;
}

/** An organization to choose, or to type where the list is not there. */
function OrganizationInput({ names, without = [], ...props }: { names: Names; without?: string[]; name: string } & Pick<ComponentProps<"input">, "id" | "aria-describedby" | "aria-invalid">) {
  // A field that turned into a list would take away what somebody has typed by then.
  if (names === undefined) return <Skeleton className="h-8 pointer-coarse:h-10" />;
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

/** What the workers of a pool have at least; null while it is read. */
function useRoom(pool: Pool): Room | null {
  const [room, setRoom] = useState<Room | null>(null);
  useEffect(() => {
    void get<Hosts>(`/api/v1/admin/workers?pool=${pool.id}`).then((found) => setRoom(smallest(found.ok ? found.value.workers : [], pool.id)));
  }, [pool.id]);
  return room;
}

/** Of every worker of the pool: how many cores, how much memory and disk. */
function ShareFields({ start, problems }: { start: Room; problems: Problems }) {
  return (
    <div className="grid grid-cols-3 items-start gap-2">
      {PARTS.map(({ key, label, after, unit }) => (
        <Field key={key} label={label} error={problems[key]}>
          {(wiring) => (
            <InputGroup>
              <InputGroupInput {...wiring} name={key} inputMode="decimal" autoComplete="off" defaultValue={startOf(start, key, unit)} />
              {after}
            </InputGroup>
          )}
        </Field>
      ))}
    </div>
  );
}

const TOO_LARGE = "Together the shares would be larger than the smallest worker of the pool.";
const NONE: Room = { cpu_millis: null, memory_bytes: null, disk_bytes: null };

/** The share of one that may use the pool already. */
function ShareForm({ pool, slug, room, onDone }: { pool: Pool; slug: string; room: Room; onDone: () => void }) {
  const { busy, send } = useChange();
  const now = pool.shares[slug];
  const left = leftOf(room, pool.shares, slug);
  const path = grantPath(pool, slug);
  const { form, problems, setProblems } = useForm(async (values): Promise<Problems | void> => {
    const { share, problems: wrong } = readShare(values, left, now);
    if (!share) return wrong;
    const result = await send("share", path, { method: "PUT", body: share }, `${slug} is sure of ${shareWords(share)} on every worker of ${pool.name}.`);
    if (result.ok) return onDone();
    return { form: result.error.message.includes("larger than") ? TOO_LARGE : why(result.error) };
  });
  async function none() {
    const result = await send("none", path, { method: "PUT", body: {} }, `${slug} has no share of ${pool.name} any more, and may use all of it.`);
    if (result.ok) onDone();
    else setProblems({ form: why(result.error) });
  }
  return (
    <form {...form} aria-label={`Share of ${slug}`} className="flex flex-col gap-3 pt-1 pr-2 pb-2">
      <ShareFields start={now ?? left} problems={problems} />
      <FormProblem>{problems.form}</FormProblem>
      <div className="flex flex-wrap gap-2">
        <BusyButton type="submit" size="sm" variant="primary" busy={busy === "share"}>
          Save share
        </BusyButton>
        <Button size="sm" variant="ghost" onClick={onDone}>
          Cancel
        </Button>
        {now && pool.grants.length === 1 ? (
          <BusyButton size="sm" variant="ghost" className="ml-auto" busy={busy === "none"} onClick={none}>
            Remove the share
          </BusyButton>
        ) : null}
      </div>
    </form>
  );
}

const DIVIDED = "grid grid-cols-[minmax(0,1fr)_repeat(3,6rem)] items-start gap-x-2 gap-y-1 px-3 max-sm:grid-cols-3";

/** A share for each of those that may use the pool, all at once: one by one would close it to the others on the way. */
function DivideForm({ pool, room, onDone }: { pool: Pool; room: Room; onDone: () => void }) {
  const even = evenly(room, pool.grants.length);
  const { busy, send } = useChange();
  const { form, problems } = useForm(async (values): Promise<Problems | void> => {
    const [shares, wrong]: [Record<string, Share>, Problems] = [{}, {}];
    for (const slug of pool.grants) {
      const read = readShare(Object.fromEntries(PARTS.map(({ key }) => [key, values[`${slug} ${key}`] ?? ""])), room);
      if (read.share) shares[slug] = read.share;
      else for (const [key, problem] of Object.entries(read.problems)) wrong[`${slug} ${key}`] = problem;
    }
    if (Object.keys(wrong).length) return wrong;
    if (PARTS.some(({ key }) => room[key] !== null && Object.values(shares).reduce((sum, share) => sum + share[key], 0) > room[key])) return { form: TOO_LARGE };
    const result = await send("divide", `/api/v1/admin/pools/${pool.id}/shares`, { method: "PUT", body: { shares } }, `Each has its share of ${pool.name} now.`);
    if (result.ok) return onDone();
    return { form: result.error.message.includes("larger than") ? TOO_LARGE : why(result.error) };
  });
  return (
    <form {...form} aria-label={`Shares of ${pool.name}`} className="flex flex-col gap-3">
      <div className="max-h-96 divide-y overflow-y-auto rounded-md border">
        <div aria-hidden="true" className={`${DIVIDED} bg-well py-1.5 text-xs text-muted-foreground max-sm:hidden`}>
          <span />
          {PARTS.map(({ key, label, after }) => (
            <span key={key}>{after ? `${label}, ${after}` : label}</span>
          ))}
        </div>
        {pool.grants.map((slug) => (
          <fieldset key={slug} className={`${DIVIDED} py-2`}>
            <legend className="sr-only">{slug}</legend>
            <span aria-hidden="true" className="truncate leading-8 max-sm:col-span-3 max-sm:leading-5">
              {slug}
            </span>
            {PARTS.map(({ key, label, after, unit }) => {
              const [name, problem] = [`${slug} ${key}`, problems[`${slug} ${key}`]];
              return (
                <div key={key}>
                  <span aria-hidden="true" className="mb-1 block text-xs text-muted-foreground sm:hidden">
                    {after ? `${label}, ${after}` : label}
                  </span>
                  <Input name={name} inputMode="decimal" autoComplete="off" defaultValue={startOf(even, key, unit)} aria-label={after ? `${label}, ${after}` : label} aria-invalid={problem ? true : undefined} aria-describedby={problem ? `${name}-problem`.replaceAll(" ", "-") : undefined} />
                  {problem ? (
                    <p id={`${name}-problem`.replaceAll(" ", "-")} className="mt-1 text-xs text-fail">
                      {problem}
                    </p>
                  ) : null}
                </div>
              );
            })}
          </fieldset>
        ))}
      </div>
      <p className="text-xs text-muted-foreground">Of every worker of the pool. The smallest worker has {roomWords(room)}. A job larger than the share of its organization does not start.</p>
      <FormProblem>{problems.form}</FormProblem>
      <DialogFooter>
        <Button onClick={onDone}>Back</Button>
        <BusyButton type="submit" variant="primary" busy={busy === "divide"}>
          {busy === "divide" ? "Dividing…" : "Divide"}
        </BusyButton>
      </DialogFooter>
    </form>
  );
}

const grantPath = (pool: Pool, slug: string) => `/api/v1/admin/pools/${pool.id}/grants/${encodeURIComponent(slug)}`;

export function UsersDialog({ pool, onClose }: { pool: Pool; onClose: () => void }) {
  const { busy, send, press } = useChange();
  const names = useOrganizations();
  const room = useRoom(pool);
  const [problem, setProblem] = useState<string | null>(null);
  const [editing, setEditing] = useState<string | null>(null);
  const [dividing, setDividing] = useState(false);
  const shared = Object.keys(pool.shares).length > 0;
  const left = leftOf(room ?? NONE, pool.shares);
  const { form, problems } = useForm(async (values, target): Promise<Problems | void> => {
    const slug = (values.slug ?? "").trim();
    const unnamed = slugProblem(slug) ? (slug ? "This is not the name of an organization." : "Choose an organization.") : null;
    const read = shared ? readShare(values, left) : null;
    if (unnamed || read?.problems) return { slug: unnamed, ...read?.problems };
    const share = read?.share;
    const result = await send("grant", grantPath(pool, slug), { method: "PUT", body: share ?? {} }, `${slug} may use ${pool.name}.`);
    if (result.ok) return target.reset();
    if (result.error.message.includes("larger than")) return { form: TOO_LARGE };
    return { slug: result.error.status === 404 ? UNKNOWN : why(result.error) };
  });
  async function withdraw(slug: string) {
    setProblem(null);
    const share = pool.shares[slug];
    const letBackIn = () => void press(slug, grantPath(pool, slug), { method: "PUT", body: share ?? {} }, `${slug} may use ${pool.name} again.`, `${slug} still may not use ${pool.name}.`);
    const result = await send(slug, grantPath(pool, slug), { method: "DELETE" }, { text: `${slug} may no longer use ${pool.name}.`, undo: letBackIn });
    if (!result.ok) setProblem(why(result.error));
  }
  const size = room ? roomWords(room) : "";
  return (
    <Dialog open onOpenChange={(open) => open || onClose()}>
      <DialogContent className="max-w-xl">
        <DialogHeader>
          <DialogTitle>Who may use {pool.name}</DialogTitle>
          <DialogDescription>
            {dividing
              ? "Each gets a part of every worker for itself. What one leaves unused stays idle, and nobody can tell that there is more."
              : shared
              ? "Each has a share of every worker, and nobody else's jobs get into it. What one leaves unused stays idle."
              : "Their jobs run side by side on its workers, each in its own sandbox. Whoever comes first gets the room."}
          </DialogDescription>
        </DialogHeader>
        {dividing && room ? <DivideForm pool={pool} room={room} onDone={() => setDividing(false)} /> : null}
        {dividing ? null : pool.grants.length ? (
          <ul aria-label={`Organizations that may use ${pool.name}`} className="max-h-72 shrink-0 divide-y overflow-y-auto rounded-md border">
            {pool.grants.map((slug) => (
              <li key={slug} className="py-1 pr-1 pl-3">
                <div className="flex flex-wrap items-center justify-between gap-x-3">
                  <div className="min-w-0 flex-1 basis-48">
                    <span className="block truncate">{slug}</span>
                    {pool.shares[slug] ? <span className="block text-xs text-muted-foreground">{shareWords(pool.shares[slug])}</span> : null}
                  </div>
                  <div className="ml-auto flex">
                    {editing !== slug && room && (shared || pool.grants.length === 1) ? (
                      <Button size="sm" variant="ghost" onClick={() => setEditing(slug)}>
                        {shared ? "Change share" : "Give it a share"}
                        <span className="sr-only"> of {slug}</span>
                      </Button>
                    ) : null}
                    <BusyButton size="sm" variant="ghost" busy={busy === slug} onClick={() => withdraw(slug)}>
                      Withdraw<span className="sr-only"> {pool.name} from {slug}</span>
                    </BusyButton>
                  </div>
                </div>
                {editing === slug && room ? <ShareForm pool={pool} slug={slug} room={room} onDone={() => setEditing(null)} /> : null}
              </li>
            ))}
          </ul>
        ) : (
          <p className="text-warn">Nobody yet, so its workers get no jobs.</p>
        )}
        {shared || dividing || !room || !size || pool.grants.length < 2 ? null : (
          <div className="flex items-start justify-between gap-x-4 gap-y-2 max-sm:flex-col">
            <p className="min-w-0 text-xs text-muted-foreground">A job can wait although its organization runs nothing here, which tells that others do. With a share for each, nobody can tell.</p>
            <Button size="sm" onClick={() => setDividing(true)}>
              Divide into shares
            </Button>
          </div>
        )}
        {shared && size ? (
          <p className="text-xs text-muted-foreground">
            The smallest worker has {size}. {PARTS.some(({ key }) => left[key] === 0) ? "All of it is given away." : `Not given to anybody: ${roomWords(left)}.`}
          </p>
        ) : null}
        <form {...form} hidden={dividing} aria-label={`Let an organization use ${pool.name}`} className="flex flex-col gap-3 [&[hidden]]:hidden">
          <div className="flex items-start gap-2">
            <Field label="Let another one use it" error={problems.slug} className="min-w-0 flex-1">
              {(wiring) => <OrganizationInput key={pool.grants.length} {...wiring} name="slug" names={names} without={pool.grants} />}
            </Field>
            <BusyButton type="submit" busy={busy === "grant"} disabled={names === undefined} className="mt-[1.625rem]">
              Allow
            </BusyButton>
          </div>
          {shared && room ? <ShareFields key={JSON.stringify(left)} start={left} problems={problems} /> : null}
          <FormProblem>{problems.form}</FormProblem>
        </form>
        <div hidden={dividing} className="flex flex-col gap-1.5 text-xs text-muted-foreground [&[hidden]]:hidden">
          {shared ? (
            <p>An organization sees workers of the size of its share, and never that there is more. When its share is full, its next jobs wait for its own. A job larger than the share does not start, and is told that no worker is large enough.</p>
          ) : null}
          <p>Withdrawing keeps new jobs of that organization away. If it may use no other pool, they wait. Jobs that run already go on.</p>
        </div>
        <FormProblem>{problem}</FormProblem>
        {dividing ? null : (
          <DialogFooter>
            <Button onClick={onClose}>Close</Button>
          </DialogFooter>
        )}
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
            <BusyButton type="submit" variant="primary" busy={busy === "create"} disabled={kind === "dedicated" && names === undefined}>
              {busy === "create" ? "Creating…" : "Create pool"}
            </BusyButton>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
