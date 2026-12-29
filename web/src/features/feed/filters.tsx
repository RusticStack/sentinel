"use client";
import type { Route } from "next";
import { useRouter } from "next/navigation";
import { createContext, type ReactNode, useContext, useState } from "react";
import { useSearchText } from "@/components/form/use-search-text";
import { going } from "@/components/shell/going";
import { useShortcut } from "@/components/shell/keys";
import { SearchIcon, XIcon } from "@/components/ui/icons";
import { InputGroup, InputGroupInput } from "@/components/ui/input-group";
import { Kbd } from "@/components/ui/kbd";
import { Link } from "@/components/ui/link";
import { eventName } from "@/features/runs/names";
import { type RunsFilter, runsHref } from "@/lib/routes";
import { FilterButton } from "./filter-button";
import { STATUS } from "./status";

/** Stands for the reader among the authors. No author is called so: an author's name has no control characters. */
const ME = "\u0000me";
/** What can be chosen is worked out when somebody comes near. */
const choices = () => import("./choices");

const Typed = createContext("");
/** What is in the field and was not searched for yet. */
export const useTyped = () => useContext(Typed);

/** The filters above the `children` they are for, which can change with every answer while the field stays. */
export function Filtered({ children, ...filters }: Omit<RunFiltersProps, "onType"> & { children: ReactNode }) {
  const [typed, setTyped] = useState("");
  return (
    <>
      <RunFilters {...filters} onType={setTyped} />
      <Typed value={typed}>{children}</Typed>
    </>
  );
}

interface RunFiltersProps {
  filter: RunsFilter;
  /** The page of the list. */
  at: Route;
  narrow: string | null;
  onType: (text: string) => void;
}

/** One line that narrows the list. All of it is in the address; what is only typed narrows the rows in hand until Enter. */
function RunFilters({ filter, at, narrow, onType }: RunFiltersProps) {
  const router = useRouter();
  const { repository, branch, pipeline, state, event, author, mine, q } = filter;
  const input = useSearchText(q ?? "", () => onType(""));
  const base = { ...filter, after: undefined };
  const everywhere = at === runsHref();
  useShortcut("/", "Search runs", () => input.current?.select());
  const open = (change: RunsFilter) => {
    going();
    router.replace(runsHref({ ...base, ...change }, at), { scroll: false });
  };
  const hidden = Object.entries({ repository: everywhere ? repository : undefined, branch, pipeline, state, event, author, mine: mine && "1" });
  return (
    <div className="flex items-center gap-2 px-(--gutter) py-3 max-xl:flex-wrap">
      <form
        role="search"
        action={at}
        className="min-w-48 flex-1 max-xl:w-full max-xl:flex-none xl:max-w-80"
        onSubmit={(event) => {
          event.preventDefault();
          const text = input.current!.value.trim();
          if (text !== (q ?? "")) open({ q: text || undefined });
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
            placeholder="Branch, #number, commit"
            defaultValue={q}
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            maxLength={200}
            onChange={(event) => onType(event.target.value)}
            onKeyDown={(event) => {
              if (event.key !== "Escape") return;
              // First what was typed, then the field.
              if (event.currentTarget.value !== (q ?? "")) {
                event.currentTarget.value = q ?? "";
                onType("");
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
                onType("");
                input.current!.form!.requestSubmit();
              }}
            >
              <XIcon className="size-3.5" />
            </button>
          ) : (
            <Kbd>/</Kbd>
          )}
        </InputGroup>
      </form>
      <div role="group" aria-label="Filters" onPointerEnter={() => void choices()} onFocus={() => void choices()} className="flex min-w-0 items-center gap-2 md:flex-wrap max-md:-mx-(--gutter) max-md:w-screen max-md:overflow-x-auto max-md:px-(--gutter) max-md:py-0.5 max-md:[scrollbar-width:none]">
        {everywhere ? <FilterButton name="Repository" shown={repository} chosen={repository} any="All repositories" choices={async () => (await choices()).repositories()} onChoose={(repository) => open({ repository, branch: undefined })} /> : null}
        {/* The controller looks for a branch or for what the reader started, not for both. */}
        <FilterButton name="Branch" shown={branch} chosen={branch} any="Every branch" free choices={async () => (await choices()).seen("branch", filter, narrow)} onChoose={(branch) => open({ branch, ...(branch ? { mine: undefined } : null) })} />
        <FilterButton name="Pipeline" shown={pipeline} chosen={pipeline} any="Every pipeline" free choices={async () => (await choices()).seen("pipeline", filter, narrow)} onChoose={(pipeline) => open({ pipeline })} />
        <FilterButton name="Status" shown={state && (STATUS[state as keyof typeof STATUS] ?? state.replaceAll("_", " "))} chosen={state} any="Every status" choices={async () => (await choices()).statuses()} onChoose={(state) => open({ state })} />
        <FilterButton name="Event" shown={event && eventName(event)} chosen={event} any="Every event" choices={async () => (await choices()).events()} onChoose={(event) => open({ event })} />
        <FilterButton
          name="Author"
          shown={mine ? "Me" : author}
          chosen={mine ? ME : author}
          any="Everybody"
          free
          choices={async () => [{ value: ME, label: "Me" }, ...(await (await choices()).seen("author", filter, narrow))]}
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
