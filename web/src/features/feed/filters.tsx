"use client";
import type { Route } from "next";
import { useRouter } from "next/navigation";
import { useEffect, useRef } from "react";
import { get } from "@/api/browser";
import type { RunPage } from "@/api/types";
import { going } from "@/components/shell/going";
import { useShortcut } from "@/components/shell/keys";
import { StateGlyph } from "@/components/state";
import { SearchIcon, XIcon } from "@/components/ui/icons";
import { InputGroup, InputGroupInput } from "@/components/ui/input-group";
import { Kbd } from "@/components/ui/kbd";
import { Link } from "@/components/ui/link";
import { eventName } from "@/features/runs/names";
import { refName } from "@/lib/format";
import { type RunsFilter, runsHref } from "@/lib/routes";
import { FilterButton } from "./filter-button";
import type { Choice } from "./filter-list";
import { knownRepositories } from "./repositories";

const STATUS = { active: "Running or waiting", passed: "Passed", allowed_failure: "Failed, allowed", failed: "Failed", canceled: "Canceled", skipped: "Skipped" };
const STATUSES: Choice[] = Object.entries(STATUS).map(([value, label]) => ({ value, label, mark: <StateGlyph state={value} /> }));
const EVENTS: Choice[] = ["push", "pull_request", "merge_group", "tag", "delete", "schedule", "manual", "poll"].map((value) => ({ value, label: eventName(value) }));
/** Stands for the reader among the authors. No author is called so: an author's name has no control characters. */
const ME = "\u0000me";
/** The controller lists neither branches nor pipelines nor authors, so what is offered comes from the newest runs. */
const LOOKED_AT = 200;

const values = (all: (string | null)[]): Choice[] => [...new Set(all)].filter((value): value is string => Boolean(value)).map((value) => ({ value, label: value }));

async function newest({ repository }: RunsFilter, narrow: string | null) {
  const query = new URLSearchParams({ limit: String(LOOKED_AT) });
  if (repository) query.set("repository", repository);
  else if (narrow) query.set("tenant", narrow);
  const answer = await get<RunPage>(`/api/v1/runs?${query}`);
  return answer.ok ? answer.value.runs : [];
}

/** One line that narrows the list. All of it is in the address; what is only typed narrows the rows in hand until Enter. */
export function RunFilters({ filter, at, narrow, onType }: { filter: RunsFilter; /** The page of the list. */ at: Route; narrow: string | null; /** Not given where there are no rows to narrow. */ onType?: (text: string) => void }) {
  const router = useRouter();
  const input = useRef<HTMLInputElement>(null);
  const { repository, branch, pipeline, state, event, author, mine, q } = filter;
  const base = { ...filter, after: undefined };
  const everywhere = at === runsHref();
  useShortcut("/", "Search runs", () => input.current?.select());
  useEffect(() => {
    if (input.current) input.current.value = q ?? "";
  }, [q]);
  const open = (change: RunsFilter) => {
    going();
    router.replace(runsHref({ ...base, ...change }, at), { scroll: false });
  };
  const search = (text: string) => {
    if (text !== (q ?? "")) open({ q: text || undefined });
  };
  const hidden = Object.entries({ repository: everywhere ? repository : undefined, branch, pipeline, state, event, author, mine: mine && "1" });
  return (
    <div className="flex items-center gap-2 px-(--gutter) py-3 max-lg:flex-wrap">
      <form
        role="search"
        action={at}
        className="min-w-48 flex-1 max-lg:w-full max-lg:flex-none lg:max-w-80"
        onSubmit={(event) => {
          event.preventDefault();
          search(input.current!.value.trim());
        }}
      >
        {hidden.map(([name, value]) => (value ? <input key={name} type="hidden" name={name} value={value} /> : null))}
        <InputGroup>
          <SearchIcon className="size-3.5" />
          <InputGroupInput
            ref={input}
            name="q"
            type="search"
            aria-label="Search runs"
            placeholder="Branch, #pull request, commit"
            defaultValue={q}
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            maxLength={200}
            onChange={(event) => onType?.(event.target.value)}
            onKeyDown={(event) => {
              if (event.key !== "Escape") return;
              // First what was typed, then the field.
              if (event.currentTarget.value !== (q ?? "")) {
                event.currentTarget.value = q ?? "";
                onType?.("");
              } else event.currentTarget.blur();
            }}
          />
          {q ? (
            <button
              type="button"
              aria-label="Clear the search"
              className="-mr-1 grid size-6 shrink-0 place-items-center rounded-md hover:text-foreground"
              onClick={() => {
                input.current!.value = "";
                onType?.("");
                search("");
              }}
            >
              <XIcon className="size-3.5" />
            </button>
          ) : (
            <Kbd>/</Kbd>
          )}
        </InputGroup>
      </form>
      <div role="group" aria-label="Filters" className="flex min-w-0 items-center gap-2 md:flex-wrap max-md:-mx-(--gutter) max-md:w-screen max-md:overflow-x-auto max-md:px-(--gutter) max-md:py-0.5 max-md:[scrollbar-width:none]">
        {everywhere ? <FilterButton name="Repository" shown={repository} chosen={repository} any="All repositories" choices={async () => (await knownRepositories()).map(({ name, state }) => ({ value: name, label: name, mark: state ? <StateGlyph state={state} /> : null }))} onChoose={(repository) => open({ repository, branch: undefined })} /> : null}
        {/* The controller looks for a branch or for what the reader started, not for both. */}
        <FilterButton name="Branch" shown={branch} chosen={branch} any="Every branch" free choices={async () => values((await newest(filter, narrow)).map(({ ref }) => (ref?.startsWith("refs/heads/") ? refName(ref) : null)))} onChoose={(branch) => open({ branch, ...(branch ? { mine: undefined } : null) })} />
        <FilterButton name="Pipeline" shown={pipeline} chosen={pipeline} any="Every pipeline" free choices={async () => values((await newest(filter, narrow)).map(({ pipeline }) => pipeline))} onChoose={(pipeline) => open({ pipeline })} />
        <FilterButton name="Status" shown={state && (STATUS[state as keyof typeof STATUS] ?? state.replaceAll("_", " "))} chosen={state} any="Every status" choices={STATUSES} onChoose={(state) => open({ state })} />
        <FilterButton name="Event" shown={event && eventName(event)} chosen={event} any="Every event" choices={EVENTS} onChoose={(event) => open({ event })} />
        <FilterButton
          name="Author"
          shown={mine ? "Me" : author}
          chosen={mine ? ME : author}
          any="Everybody"
          free
          choices={async () => [{ value: ME, label: "Me" }, ...values((await newest(filter, narrow)).map(({ author }) => author))]}
          onChoose={(chosen) => open(chosen === ME ? { mine: true, author: undefined, branch: undefined } : { mine: undefined, author: chosen })}
        />
        {branch || pipeline || state || event || author || mine || (everywhere && repository) ? (
          <Link href={runsHref({ q }, at)} replace scroll={false} className="shrink-0 rounded-md px-1.5 py-1 text-xs text-muted-foreground hover:text-foreground">
            Clear
          </Link>
        ) : null}
      </div>
    </div>
  );
}
