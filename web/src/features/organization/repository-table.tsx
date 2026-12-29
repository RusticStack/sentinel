"use client";
import { useDeferredValue, useState } from "react";
import { Segments } from "@/components/page/segments";
import { StateGlyph } from "@/components/state";
import { type Column, DataTable } from "@/components/table/data-table";
import { RowLink } from "@/components/table/opens";
import { Ago } from "@/components/time/elapsed";
import { Button, buttonVariants } from "@/components/ui/button";
import { Empty } from "@/components/ui/empty";
import { EllipsisIcon, SearchIcon } from "@/components/ui/icons";
import { InputGroup, InputGroupInput } from "@/components/ui/input-group";
import { Link } from "@/components/ui/link";
import { MenuButton } from "@/components/ui/menu-button";
import { count, duration } from "@/lib/format";
import { organizationHref } from "@/lib/places";
import { refusedHref, repositoryHref } from "@/lib/routes";
import { type Found, usePipelines } from "./pipelines";
import { linksOf } from "./repository-links";

export interface RepositoryRow {
  id: string;
  name: string;
  /** Null when no run has finished; undefined when it could not be read. */
  state?: string | null;
  last_run_ms?: number | null;
  usual_ms?: number | null;
  github?: Reported;
}

/** What waits between Sentinel and GitHub, with the age of the oldest. */
export interface Reported {
  late: boolean;
  /** Empty when nothing waits. */
  waiting: string;
  /** Results GitHub did not take in the last 24 hours. */
  refused: number;
  /** The last result GitHub took. */
  published_ms: number | null;
}

/** Fewer repositories than this are found by looking. */
const FILTERED_FROM = 12;
/** Rows drawn at once. */
const PAGE = 100;

const neverRan = ({ state, last_run_ms }: RepositoryRow) => state !== undefined && !last_run_ms;

/** What stands between a repository and its first run, the first to do something about first. */
const BEFORE: { is: Found; head: string; note?: string; says: string; warn?: boolean }[] = [
  { is: "missing", head: "No pipeline yet", note: "Each opens on one that fits what is in it.", says: "None yet" },
  { is: "invalid", head: "The pipeline does not compile", note: "Each opens on what is wrong.", says: "Does not compile", warn: true },
  { is: "empty", head: "No commit yet", says: "No commit yet" },
  { is: "unread", head: "Could not be looked at", note: "Its Git server did not answer, or it has no source.", says: "Could not be read", warn: true },
  { is: "valid", head: "Ready", note: "The next push starts a run.", says: "On the default branch" },
];

export function RepositoryTable({ slug, admin, repositories: every, waiting }: { slug: string; admin: boolean; repositories: RepositoryRow[]; /** Only those that never ran, with what they lack. */ waiting: boolean }) {
  const [text, setText] = useState("");
  const [drawn, setDrawn] = useState(PAGE);
  const wanted = useDeferredValue(text.trim().toLowerCase());
  const never = every.filter(neverRan);
  const repositories = waiting ? never : every;
  const looking = waiting && admin;
  const pipelines = usePipelines(slug, looking ? never.slice(0, drawn).map(({ name }) => name) : []);
  const matching = repositories.filter(({ name }) => name.toLowerCase().includes(wanted));
  const late = matching.filter(({ github }) => github?.late);
  const rest = matching.filter(({ github }) => !github?.late);

  // An administrator who comes from the organization's settings wants those of the repository.
  const tab = admin ? "settings" : "";

  const all: Column<RepositoryRow>[] = [
    {
      head: "Repository",
      width: "md:w-[38%]",
      cell: ({ id, name }) => (
        <RowLink href={repositoryHref(id, tab)} title={name} className="-my-1 truncate py-1">
          {name}
        </RowLink>
      ),
    },
    {
      head: "Last run",
      width: "md:w-36",
      cell: ({ state, last_run_ms }) =>
        last_run_ms ? (
          <Ago ms={last_run_ms} />
        ) : state === undefined ? null : (
          <span className="text-faint">No run yet</span>
        ),
    },
    {
      head: "Usually takes",
      width: "md:w-36",
      priority: 2,
      cell: ({ usual_ms }) =>
        usual_ms ? (
          <>
            <span className="md:hidden">usually </span>
            {duration(usual_ms)}
          </>
        ) : null,
    },
    ...(!waiting && repositories.some(({ github }) => github)
      ? [
          {
            head: "Reported to GitHub",
            cell: ({ id, github }: RepositoryRow) =>
              !github ? null : github.waiting || github.refused ? (
                <>
                  {github.waiting ? <span className={github.late ? "block text-warn" : "block"}>{github.waiting}</span> : null}
                  {github.refused ? (
                    <Link href={refusedHref(id)} className="-my-0.5 inline-block py-0.5 text-warn underline decoration-current/40 hover:decoration-current">
                      {count(github.refused, "result")} refused in 24 hours
                    </Link>
                  ) : null}
                </>
              ) : github.published_ms ? (
                <>
                  <span className="md:hidden">told GitHub </span>
                  <Ago ms={github.published_ms} />
                </>
              ) : (
                <span className="text-faint">
                  <span className="max-md:hidden">Nothing yet</span>
                  <span className="md:hidden">nothing told to GitHub yet</span>
                </span>
              ),
          } satisfies Column<RepositoryRow>,
        ]
      : []),
    {
      head: "Actions",
      silent: true,
      width: "w-14",
      align: "end",
      phone: "menu",
      cell: ({ id, name }) => (
        <MenuButton items={() => linksOf(id, slug, name, admin)} aria-label={`More about ${name}`} className={buttonVariants({ variant: "ghost", size: "icon-sm", className: "-my-1 -mr-1.5 align-middle" })}>
          <EllipsisIcon />
        </MenuButton>
      ),
    },
  ];

  const columns = !waiting
    ? all
    : all.flatMap((column): Column<RepositoryRow>[] => {
        if (column.head === "Last run") return looking ? [{ head: "Pipeline", cell: ({ name }) => <PipelineWords is={pipelines.get(name)} /> }] : [column];
        return column.head === "Usually takes" ? [] : [column];
      });

  // Rows would change places under the pointer as the answers come, so they are sorted once all are there.
  const unknown = looking ? never.slice(0, drawn).filter(({ name }) => !pipelines.has(name)).length : 0;
  const before = looking && !unknown ? BEFORE.map(({ is, head, note }) => ({ key: is, head, note, rows: matching.slice(0, drawn).filter(({ name }) => pipelines.get(name) === is) })).flatMap((group) => (group.rows.length ? [{ ...group, count: group.rows.length }] : [])) : null;
  const asked = Math.min(never.length, drawn);

  return (
    <>
      {every.length >= FILTERED_FROM || never.length ? (
        <div className="flex flex-wrap items-center gap-x-4 gap-y-3 border-t px-(--gutter) py-3">
          {every.length >= FILTERED_FROM ? (
            <InputGroup className="sm:max-w-72">
              <SearchIcon className="size-4 shrink-0" />
              <InputGroupInput type="search" aria-label="Find a repository" placeholder="Find a repository" value={text} onChange={(event) => setText(event.currentTarget.value)} autoComplete="off" spellCheck={false} />
            </InputGroup>
          ) : null}
          {never.length || waiting ? (
            <Segments
              label="Which repositories"
              segments={[
                { label: "All", href: organizationHref(slug, "repositories"), count: every.length, current: !waiting },
                { label: "Never ran", href: organizationHref(slug, "repositories", { show: "waiting" }), count: never.length, current: waiting },
              ]}
            />
          ) : null}
          {unknown ? (
            <p role="status" className="text-xs text-muted-foreground">
              Looking for their pipelines, {asked - unknown} of {asked}
            </p>
          ) : null}
        </div>
      ) : null}
      {waiting && !never.length ? (
        <Empty title="Every repository has run" className="border-t" />
      ) : matching.length ? (
        <DataTable
          label={`Repositories of ${slug}`}
          columns={columns}
          groups={before ?? [
            ...(late.length ? [{ key: "late", head: "Behind on GitHub", count: late.length, note: "Nothing is lost: Sentinel keeps trying.", rows: late.slice(0, drawn) }] : []),
            { key: "rest", head: late.length && rest.length ? "Up to date" : undefined, count: rest.length, rows: rest.slice(0, Math.max(0, drawn - late.length)) },
          ]}
          rowKey={({ id }) => id}
          opens={({ id }) => repositoryHref(id, tab)}
          mark={({ state, name }) => (looking && pipelines.get(name) === "valid" ? <StateGlyph state="pending" size={16} label="Waits for its first push" /> : state ? <StateGlyph state={state} size={16} label={`Newest result: ${state.replaceAll("_", " ")}`} /> : <StateGlyph state="skipped" size={16} />)}
        />
      ) : (
        <Empty
          title="No repository matches"
          className="border-t"
          action={
            <Button size="sm" onClick={() => setText("")}>
              Show all repositories
            </Button>
          }
        >
          No name has “{text.trim()}” in it.
        </Empty>
      )}
      {matching.length > drawn ? (
        <div className="flex items-center gap-3 px-(--gutter) py-3 text-muted-foreground">
          <Button size="sm" onClick={() => setDrawn(drawn + PAGE)}>
            Show more
          </Button>
          {drawn} of {matching.length}
        </div>
      ) : null}
    </>
  );
}

function PipelineWords({ is }: { is: Found | undefined }) {
  const of = BEFORE.find((each) => each.is === is);
  if (!of) return <span className="text-faint">Looking…</span>;
  return (
    <span className={of.warn ? "text-warn" : is === "valid" ? "text-muted-foreground" : ""}>
      <span className="md:hidden">pipeline: </span>
      {of.says}
    </span>
  );
}
