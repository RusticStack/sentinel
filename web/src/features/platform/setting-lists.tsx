"use client";
import { lazy, type ReactNode, Suspense, useState } from "react";
import { BusyButton } from "@/components/form/busy-button";
import { Field } from "@/components/form/field";
import { FormProblem } from "@/components/form/form-problem";
import { useChange, why } from "@/components/form/use-change";
import { type Problems, useForm } from "@/components/form/use-form";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Link } from "@/components/ui/link";
import { NativeSelect } from "@/components/ui/native-select";
import { sizeOf } from "@/features/organization/runner-words";
import { slugProblem } from "@/lib/fields";
import { organizationHref } from "@/lib/places";
import { SETTINGS } from "./amounts-form";
import { destinationProblem, domainProblem, joinOf } from "./settings";

const Confirm = lazy(() => import("@/components/form/confirm"));

interface EntriesProps {
  label: string;
  entries: string[];
  empty: ReactNode;
  show: (entry: string) => ReactNode;
  /** What an entry is called in a question. */
  name: (entry: string) => string;
  /** What taking one away does. */
  effect: string;
  onRemove: (entry: string) => Promise<string | null>;
}

/** The entries of a setting that is a list. Each is added and removed by itself. */
function Entries({ label, entries, empty, show, name, effect, onRemove }: EntriesProps) {
  const [removing, setRemoving] = useState<string | null>(null);
  return (
    <>
      {entries.length ? (
        <ul aria-label={label} className="border-t">
          {entries.map((entry) => (
            <li key={entry} className="flex min-h-10 items-center justify-between gap-4 border-b px-(--gutter) py-1.5">
              <div className="min-w-0">{show(entry)}</div>
              <Button variant="ghost" size="sm" className="-mr-2.5" aria-haspopup="dialog" onClick={() => setRemoving(entry)}>
                Remove<span className="sr-only"> {name(entry)}</span>
              </Button>
            </li>
          ))}
        </ul>
      ) : (
        <p className="max-w-[72ch] px-(--gutter) pb-1 text-muted-foreground">{empty}</p>
      )}
      <Suspense fallback={null}>
        {removing ? (
          <Confirm title={`Remove ${name(removing)}?`} action="Remove" leaves onConfirm={() => onRemove(removing)} onClose={() => setRemoving(null)}>
            <p>{effect}</p>
          </Confirm>
        ) : null}
      </Suspense>
    </>
  );
}

/** Saves a list as a whole: the controller has no way to add one entry. */
function useList(entries: string[], patchOf: (next: string[]) => object) {
  const { busy, send } = useChange();
  const save = async (key: string, next: string[], done: string) => {
    const result = await send(key, SETTINGS, { method: "PATCH", body: patchOf(next) }, done);
    return result.ok ? null : why(result.error);
  };
  return { busy: busy === "add", add: (entry: string, done: string) => save("add", [...entries, entry], done), remove: (entry: string, done: string) => save("remove", entries.filter((each) => each !== entry), done) };
}

const ROW = "flex flex-wrap items-start gap-x-3 gap-y-3 px-(--gutter) py-3";
/** Level with the controls, whose labels stand above them. */
const LEVEL = "sm:mt-[1.625rem]";

export function Destinations({ entries }: { entries: string[] }) {
  const list = useList(entries, (source_destinations) => ({ source_destinations }));
  const { form, problems } = useForm(async (values, target): Promise<Problems | void> => {
    const entry = (values.destination ?? "").trim();
    const wrong = destinationProblem(entry) ?? (entries.includes(entry) ? "It is in the list already." : null);
    if (wrong) return { destination: wrong };
    const refused = await list.add(entry, `Repositories may come from ${entry}.`);
    if (refused) return { destination: refused };
    target.reset();
  });
  return (
    <>
      <Entries
        label="Git servers"
        entries={entries}
        empty="None, so repositories come from GitHub only."
        show={(entry) => <code className="font-mono text-xs break-all">{entry}</code>}
        name={(entry) => entry}
        effect="Its repositories stay, but nothing is read from there any more: pushes start no runs, and runs that need its code fail."
        onRemove={(entry) => list.remove(entry, `${entry} is removed.`)}
      />
      <form {...form} aria-label="Add a Git server" className={ROW}>
        <Field label="Add a server" hint="https://host or ssh://user@host, with a port where it needs one." error={problems.destination} className="w-full sm:w-96">
          {(wiring) => <Input {...wiring} name="destination" placeholder="https://git.example.com" autoComplete="off" autoCapitalize="none" spellCheck={false} />}
        </Field>
        <BusyButton type="submit" busy={list.busy} className={LEVEL}>
          Add
        </BusyButton>
      </form>
    </>
  );
}

const SIZES = [2, 4, 8, 16, 32];

export function RunnerClasses({ entries }: { entries: string[] }) {
  const list = useList(entries, (classes) => ({ runners: { classes } }));
  const [cores, setCores] = useState("4");
  const [arch, setArch] = useState("");
  const label = `sentinel-${cores}vcpu-ubuntu-2404${arch}`;
  const { form, problems } = useForm(async (): Promise<Problems | void> => {
    if (entries.includes(label)) return { form: `${label} is offered already.` };
    const refused = await list.add(label, `${label} is offered.`);
    if (refused) return { form: refused };
  });
  return (
    <>
      <Entries
        label="Runner labels"
        entries={entries}
        empty="None, so no job of GitHub Actions can run here, whatever an organization turns on."
        show={(entry) => (
          <span className="flex flex-wrap items-baseline gap-x-4">
            <code className="font-mono text-xs break-all">{entry}</code>
            <span className="text-xs text-muted-foreground">{sizeOf(entry)}</span>
          </span>
        )}
        name={(entry) => entry}
        effect="Jobs that name it wait at GitHub until it is offered again or their label is changed. GitHub cancels a job that waits for 24 hours."
        onRemove={(entry) => list.remove(entry, `${entry} is no longer offered.`)}
      />
      <form {...form} aria-label="Offer another label" className={ROW}>
        <Field label="Cores" className="w-24">
          {(wiring) => (
            <NativeSelect {...wiring} value={cores} onChange={(event) => setCores(event.target.value)} className="w-full">
              {SIZES.map((size) => (
                <option key={size}>{size}</option>
              ))}
            </NativeSelect>
          )}
        </Field>
        <Field label="Processor" className="w-36">
          {(wiring) => (
            <NativeSelect {...wiring} value={arch} onChange={(event) => setArch(event.target.value)} className="w-full">
              <option value="">x86-64</option>
              <option value="-arm">ARM</option>
            </NativeSelect>
          )}
        </Field>
        <BusyButton type="submit" busy={list.busy} className={LEVEL}>
          Offer it
        </BusyButton>
        <p className="w-full text-xs text-muted-foreground">
          As <code className="font-mono text-foreground">{label}</code>. A worker serves it once the label is in its own configuration; each job reserves {cores} cores and {Number(cores) * 2} GiB.
        </p>
        <FormProblem>{problems.form}</FormProblem>
      </form>
    </>
  );
}

export function JoiningDomains({ entries }: { entries: string[] }) {
  const list = useList(entries, (auto_join) => ({ auto_join }));
  const { form, problems } = useForm(async (values, target): Promise<Problems | void> => {
    const [domain, organization] = [(values.domain ?? "").trim().toLowerCase(), (values.organization ?? "").trim()];
    const wrong = { domain: domainProblem(domain) ?? (entries.some((entry) => joinOf(entry).domain === domain) ? "It is in the list already." : null), organization: organization ? slugProblem(organization) : null };
    if (wrong.domain || wrong.organization) return wrong;
    const refused = await list.add(organization ? `${domain}=${organization}` : domain, `People at ${domain} join by themselves from now on.`);
    if (refused) return { form: refused };
    target.reset();
  });
  return (
    <>
      <Entries
        label="Email domains"
        entries={entries}
        empty="None: people join by invitation, or when an administrator adds them."
        show={(entry) => {
          const { domain, organization, derived } = joinOf(entry);
          return (
            <span className="flex flex-wrap items-baseline gap-x-2">
              <span className="break-all">{domain}</span>
              <span className="text-muted-foreground">
                joins{" "}
                {derived ? (
                  <>
                    <span className="text-foreground">{organization}</span>, which is made when the first of them comes
                  </>
                ) : (
                  <Link href={organizationHref(organization)} className="text-foreground underline decoration-line-strong hover:decoration-current">
                    {organization}
                  </Link>
                )}
              </span>
            </span>
          );
        }}
        name={(entry) => joinOf(entry).domain}
        effect="Nobody else joins through it. Whoever is a member already stays one."
        onRemove={(entry) => list.remove(entry, `${joinOf(entry).domain} is removed.`)}
      />
      <form {...form} aria-label="Add an email domain" className={ROW}>
        <Field label="Email domain" error={problems.domain} className="w-full sm:w-56">
          {(wiring) => <Input {...wiring} name="domain" placeholder="example.com" autoComplete="off" autoCapitalize="none" spellCheck={false} />}
        </Field>
        <Field label="Organization" hint="Empty: one named after the domain." error={problems.organization} className="w-full sm:w-56">
          {(wiring) => <Input {...wiring} name="organization" autoComplete="off" autoCapitalize="none" spellCheck={false} maxLength={63} />}
        </Field>
        <BusyButton type="submit" busy={list.busy} className={LEVEL}>
          Add
        </BusyButton>
        <div className="w-full empty:hidden">
          <FormProblem>{problems.form}</FormProblem>
        </div>
      </form>
    </>
  );
}
