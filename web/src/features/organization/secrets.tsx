"use client";
import { useRouter } from "next/navigation";
import { type ReactNode, useState } from "react";
import type { Secret, SecretBinding } from "@/api/administration";
import { useChange } from "@/components/form/use-change";
import { type Column, DataTable } from "@/components/table/data-table";
import { Ago } from "@/components/time/elapsed";
import { Button, buttonVariants } from "@/components/ui/button";
import { Empty } from "@/components/ui/empty";
import { EllipsisIcon, KeyRoundIcon, ListEndIcon, LockIcon, PencilIcon, Trash2Icon } from "@/components/ui/icons";
import { MenuButton, type MenuEntry } from "@/components/ui/menu-button";
import { NativeSelect } from "@/components/ui/native-select";
import { later } from "@/lib/later";
import { organizationHref } from "@/lib/places";
import type { SecretQuestion } from "./secret-dialogs";
import { MOVED, once, receiver, RULES, secretPath } from "./secret-paths";

const load = () => import("./secret-dialogs");
const Dialogs = later(load);
const loadImport = () => import("./secret-import");
const Import = later(loadImport);
const Final = later(() => import("@/components/form/final"));

export interface SecretsView {
  slug: string;
  /** Null for the secrets of the whole organization. */
  repo: string | null;
  secrets: Secret[];
  bindings: SecretBinding[];
  /** The organization's own, for a repository whose reader may see them. */
  shared: Secret[];
  /** Those of the organization that every job here gets when it names one. */
  forAll: string[];
  repositories: string[];
}

/** One dialog about secrets at a time, and the way to open it. */
function useQuestions(view: SecretsView): [ask: (question: SecretQuestion | { of: "import" }) => void, dialog: ReactNode] {
  const [asked, ask] = useState<SecretQuestion | { of: "import" } | null>(null);
  const close = () => ask(null);
  if (asked?.of === "import") return [ask, view.repo ? <Import key="import" slug={view.slug} repo={view.repo} onClose={close} /> : null];
  return [ask, asked ? <Dialogs key="dialog" {...view} asked={asked} onAsk={ask} onClose={close} /> : null];
}

export function AddSecret({ size, ...view }: SecretsView & { size?: "sm" }) {
  const [ask, dialog] = useQuestions(view);
  return (
    <>
      <Button variant="primary" size={size} aria-haspopup="dialog" onPointerEnter={load} onFocus={load} onClick={() => ask({ of: "set" })}>
        Add a secret
      </Button>
      {dialog}
    </>
  );
}

/** Whose secrets are shown. A page has one owner's: the names of two may be equal. */
export function SecretScope({ slug, repo, repositories, whole }: { slug: string; repo: string | null; repositories: string[]; /** The reader may see the organization's own. */ whole: boolean }) {
  const router = useRouter();
  return (
    <label className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
    <span className="text-muted-foreground">Secrets of</span>
    <NativeSelect value={repo ?? ""} onChange={(event) => router.push(organizationHref(slug, "secrets", { repo: event.target.value }))} className="w-full sm:w-72">
      {whole ? <option value="">{slug}, the whole organization</option> : null}
      <optgroup label="One repository">
        {repositories.map((name) => (
          <option key={name}>{name}</option>
        ))}
      </optgroup>
    </NativeSelect>
    </label>
  );
}

interface Line {
  key: string;
  name: string;
  /** Null for the organization's, seen from a repository. */
  secret: Secret | null;
  given: SecretBinding[];
  /** The organization's, which every repository gets. */
  all?: boolean;
}

export function SecretTable({ given: allowed, ...view }: SecretsView & { /** For the organization's own: the repositories that may use each, by name; missing where it was not read. */ given: Record<string, { names: string[]; more: boolean }> }) {
  const { slug, repo, secrets, bindings, shared, forAll } = view;
  const { send } = useChange();
  const [ask, dialog] = useQuestions(view);
  const [deleting, setDeleting] = useState<Secret | null>(null);
  const live = secrets.filter(({ active }) => active);
  // A deleted one is still its own: who was given it stays on record.
  const own = new Set(secrets.map(({ id }) => id));
  const foreign = bindings.filter(({ secret }) => !own.has(secret));
  const of = (name: string, from: SecretBinding[]) => from.filter((each) => each.name === name);
  const lines: Line[] = live.map((secret) => ({ key: secret.id, name: secret.name, secret, given: of(secret.name, bindings) }));
  const used: Line[] = [...new Set(foreign.map(({ name }) => name))].map((name) => ({ key: `shared ${name}`, name, secret: shared.find((each) => each.name === name) ?? null, given: of(name, foreign) }));
  used.push(...forAll.map((name) => ({ key: `all ${name}`, name, secret: shared.find((each) => each.name === name) ?? null, given: [], all: true })));
  const gone: Line[] = secrets.filter(({ active }) => !active).map((secret) => ({ key: secret.id, name: secret.name, secret, given: bindings.filter((each) => each.secret === secret.id) }));

  const columns: Column<Line>[] = [
    {
      head: "Name",
      width: "md:w-[32%]",
      cell: ({ name, secret }) => (
        <span className="flex min-w-0 items-center gap-2">
          <span title={name} className={`truncate font-mono text-xs ${secret && !secret.active ? "text-faint line-through" : ""}`}>
            {name}
          </span>
          {secret?.active && secret.approval !== "none" ? (
            <span title={`${RULES[secret.approval]}.`} className="flex shrink-0 text-muted-foreground">
              <LockIcon className="size-3.5" />
              <span className="sr-only">{RULES[secret.approval]}</span>
            </span>
          ) : null}
        </span>
      ),
    },
    {
      head: "Goes to",
      flows: true,
      cell: ({ name, secret, given, all }) => {
        if (secret && !secret.active) return given.length ? <span className="text-warn">{given.map(receiver).join(", ")} still {given.length === 1 ? "expects" : "expect"} it</span> : null;
        if (all) return <>Every job that names it, in all of {slug}</>;
        if (!repo) {
          if (secret?.repositories === "all") return "All repositories, new ones too";
          const of = allowed[name];
          return !of ? null : of.names.length ? <Lines of={of.names} more={of.more} /> : <span className="text-warn">No repository yet</span>;
        }
        return given.length ? <Lines of={given.map(receiver)} /> : <span className="text-warn">No job yet</span>;
      },
    },
    {
      head: "Changed",
      flows: true,
      width: "md:w-36",
      priority: 2,
      cell: ({ secret }) =>
        secret ? (
          <>
            <span className="md:hidden">{secret.active ? "changed " : "deleted "}</span>
            <Ago ms={secret.updated_ms} />
            {secret.updated_by ? <span title={secret.updated_by} className="md:block md:truncate"> by {secret.updated_by}</span> : null}
            {secret.actions_run ? <span title={`Brought by run ${secret.actions_run} of GitHub Actions`} className="md:block md:truncate"> from GitHub</span> : null}
          </>
        ) : null,
    },
    {
      head: "Last used",
      flows: true,
      width: "md:w-28",
      cell: ({ secret }) =>
        !secret?.active ? null : secret.last_used_ms === null ? (
          <span className="text-faint">Never<span className="md:hidden"> used</span></span>
        ) : (
          <>
            <span className="md:hidden">used </span>
            <Ago ms={secret.last_used_ms} />
          </>
        ),
    },
    {
      head: "Actions",
      silent: true,
      width: "w-14",
      align: "end",
      phone: "menu",
      cell: (line) =>
        line.all || (line.secret && !line.secret.active) ? null : (
          <MenuButton items={() => entries(line)} aria-label={`More about ${line.name}`} className={buttonVariants({ variant: "ghost", size: "icon-sm", className: "-my-1 -mr-1.5 align-middle" })}>
            <EllipsisIcon />
          </MenuButton>
        ),
    },
  ];

  const any = lines.length + used.length + gone.length > 0;
  const useShared =
    repo && shared.some(({ repositories }) => repositories !== "all") ? (
      <Button aria-haspopup="dialog" onPointerEnter={load} onFocus={load} onClick={() => ask({ of: "shared" })}>
        Use a secret of {slug}
      </Button>
    ) : null;

  const fromGithub = repo ? (
    <Button aria-haspopup="dialog" onPointerEnter={loadImport} onFocus={loadImport} onClick={() => ask({ of: "import" })}>
      Import from GitHub Actions
    </Button>
  ) : null;

  const entries = ({ name, secret }: Line): MenuEntry[] => {
    const mine = secret !== null && own.has(secret.id);
    const icon = "size-4 text-muted-foreground";
    return [
      ...(repo ? [{ label: "Jobs that get it", icon: <ListEndIcon className={icon} />, onSelect: () => ask({ of: "jobs", name, shared: !mine }) } as const] : [{ label: "Repositories that get it", icon: <ListEndIcon className={icon} />, onSelect: () => ask({ of: "repositories", name }) } as const]),
      ...(mine
        ? ([
            { label: "Replace the value", icon: <PencilIcon className={icon} />, onSelect: () => ask({ of: "set", name }) },
            { label: "Require an approval", icon: <LockIcon className={icon} />, onSelect: () => ask({ of: "approval", name }) },
            "separator",
            { danger: true, label: "Delete", icon: <Trash2Icon className="size-4" />, onSelect: () => setDeleting(secret) },
          ] as const)
        : []),
    ];
  };

  return (
    <>
      {any ? (
        <DataTable
          label={`Secrets of ${repo ?? slug}`}
          columns={columns}
          groups={[
            { key: "own", head: used.length || gone.length ? `Of ${repo ?? slug}` : undefined, count: lines.length, rows: lines },
            { key: "shared", head: `Of ${slug}, used here`, count: used.length, rows: used },
            { key: "gone", head: "Deleted", count: gone.length, note: "The values are destroyed. A name can be used again.", rows: gone },
          ].filter(({ rows }) => rows.length)}
          rowKey={({ key }) => key}
          mark={() => <KeyRoundIcon className="text-faint" />}
        />
      ) : (
        <Empty title={`${repo ?? slug} has no secret yet`} className="border-t" action={<div className="flex flex-wrap gap-2"><AddSecret {...view} />{fromGithub}{useShared}</div>}>
          A secret is written once and never shown again. {repo ? "You name the jobs that get it." : "You choose the repositories that may use it."}
        </Empty>
      )}
      {any && (fromGithub || useShared) ? <div className="flex flex-wrap gap-2 px-(--gutter) py-3">{fromGithub}{useShared}</div> : null}
      {dialog}
      {deleting ? (
        <Final
          title={`Delete ${deleting.name}?`}
          action="Delete secret"
          name={deleting.name}
          last={`Every version of the secret is destroyed. ${lost(deleting.name)}`}
          onConfirm={async (proof) => {
            const result = await send("delete", secretPath(slug, deleting.name, repo), { method: "DELETE", headers: once(deleting.version), body: { proof } }, `${deleting.name} is deleted.`);
            return result.ok ? null : result.error.status === 409 ? MOVED : result.error;
          }}
          onClose={() => setDeleting(null)}
        >
          <p>Every version of its value is destroyed and cannot be brought back.</p>
          <p>{lost(deleting.name)}</p>
        </Final>
      ) : null}
    </>
  );

  /** Whom the deletion of one hits. */
  function lost(name: string): string {
    if (repo) {
      const given = of(name, bindings);
      return given.length ? `It goes to ${listed(given.map(receiver), false)}. From now on a job that names it fails.` : "No job gets it now, so nothing that works stops.";
    }
    if (live.some((each) => each.name === name && each.repositories === "all")) return `Every job of ${slug} that names it fails from now on.`;
    const at = allowed[name];
    return at && !at.names.length ? "No repository may use it, so nothing that works stops." : `Jobs that name it fail from now on${at ? `, in ${listed(at.names, at.more)}` : ""}.`;
  }
}

/** A line each, so that a long name is cut and does not push the others around. */
function Lines({ of, more }: { of: string[]; more?: boolean }) {
  const shown = of.length > 3 ? of.slice(0, 2) : of;
  const rest = of.length - shown.length;
  return (
    <>
      {shown.map((each, i) => (
        <span key={each} title={each} className="md:block md:truncate">
          {each}
          {i + 1 < shown.length ? <span className="md:sr-only">, </span> : null}
        </span>
      ))}
      {rest ? <span className="md:block"> and {rest}{more ? " or" : ""} more</span> : null}
    </>
  );
}

/** "app, docs and 3 more". */
function listed(names: string[], more: boolean): string {
  const shown = names.slice(0, names.length > 3 ? 2 : 3);
  const rest = names.length - shown.length;
  return rest ? `${shown.join(", ")} and ${rest}${more ? " or" : ""} more` : shown.join(", ").replace(/, (?!step )([^,]*(?:, step [^,]*)?)$/, " and $1");
}
