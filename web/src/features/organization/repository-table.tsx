"use client";
import { useDeferredValue, useState } from "react";
import { StateGlyph } from "@/components/state";
import { type Column, DataTable } from "@/components/table/data-table";
import { type MenuEntry, RowMenu, useRowMenu } from "@/components/table/row-menu";
import { Ago } from "@/components/time/elapsed";
import { Button } from "@/components/ui/button";
import { Empty } from "@/components/ui/empty";
import { EllipsisIcon, SearchIcon } from "@/components/ui/icons";
import { InputGroup, InputGroupInput } from "@/components/ui/input-group";
import { Link } from "@/components/ui/link";
import { duration } from "@/lib/format";
import { repositoryHref } from "@/lib/places";
import { feedHref } from "@/lib/routes";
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
  text: string;
  /** The last result GitHub took. */
  published_ms: number | null;
}

/** Fewer repositories than this are found by looking. */
const FILTERED_FROM = 12;
/** Rows drawn at once. */
const PAGE = 100;

export function RepositoryTable({ slug, admin, repositories }: { slug: string; admin: boolean; repositories: RepositoryRow[] }) {
  const menu = useRowMenu();
  const [text, setText] = useState("");
  const [drawn, setDrawn] = useState(PAGE);
  const wanted = useDeferredValue(text.trim().toLowerCase());
  const matching = repositories.filter(({ name }) => name.toLowerCase().includes(wanted));
  const late = matching.filter(({ github }) => github?.late);
  const rest = matching.filter(({ github }) => !github?.late);
  const chosen = repositories.find(({ id }) => id === menu.at?.key);

  const columns: Column<RepositoryRow>[] = [
    {
      head: "Repository",
      width: "md:w-[38%]",
      cell: ({ name }) => (
        <Link href={repositoryHref(slug, name)} title={name} className="truncate decoration-line-strong hover:underline">
          {name}
        </Link>
      ),
    },
    {
      head: "Last run",
      width: "md:w-36",
      cell: ({ name, state, last_run_ms }) =>
        last_run_ms ? (
          <Link href={feedHref({ repo: `${slug}/${name}` })} className="decoration-line-strong hover:text-foreground hover:underline">
            <Ago ms={last_run_ms} />
          </Link>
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
    ...(repositories.some(({ github }) => github)
      ? [
          {
            head: "Reported to GitHub",
            cell: ({ github }: RepositoryRow) => (!github ? null : github.text ? <span className={github.late ? "text-warn" : ""}>{github.text}</span> : github.published_ms ? <><span className="md:hidden">told GitHub </span><Ago ms={github.published_ms} /></> : <span className="text-faint max-md:hidden">Nothing yet</span>),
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
        <Button variant="ghost" size="icon-sm" className="-my-1 -mr-1.5 align-middle" aria-label={`More about ${name}`} {...menu.trigger(id)}>
          <EllipsisIcon />
        </Button>
      ),
    },
  ];

  return (
    <>
      {repositories.length >= FILTERED_FROM ? (
        <div className="border-t px-(--gutter) py-3">
          <InputGroup className="sm:max-w-72">
            <SearchIcon className="size-4 shrink-0" />
            <InputGroupInput type="search" aria-label="Find a repository" placeholder="Name" value={text} onChange={(event) => setText(event.currentTarget.value)} autoComplete="off" spellCheck={false} />
          </InputGroup>
        </div>
      ) : null}
      {matching.length ? (
        <DataTable
          label={`Repositories of ${slug}`}
          columns={columns}
          groups={[
            ...(late.length ? [{ key: "late", head: "Behind on GitHub", count: late.length, note: "Nothing is lost: Sentinel keeps trying.", rows: late.slice(0, drawn) }] : []),
            { key: "rest", head: late.length && rest.length ? "Up to date" : undefined, count: rest.length, rows: rest.slice(0, Math.max(0, drawn - late.length)) },
          ]}
          rowKey={({ id }) => id}
          mark={({ state }) => (state ? <StateGlyph state={state} size={16} label={`Newest result: ${state.replaceAll("_", " ")}`} /> : <StateGlyph state="skipped" size={16} />)}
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
      {chosen ? <RowMenu menu={menu} align="end" label={`More about ${chosen.name}`} entries={linksOf(slug, chosen.name, admin).map((each): MenuEntry => ({ kind: "link", ...each }))} /> : null}
    </>
  );
}
