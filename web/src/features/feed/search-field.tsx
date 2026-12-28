"use client";
import { useRouter } from "next/navigation";
import { useEffect, useRef } from "react";
import { going } from "@/components/shell/going";
import { useShortcut } from "@/components/shell/keys";
import { SearchIcon, XIcon } from "@/components/ui/icons";
import { InputGroup, InputGroupInput } from "@/components/ui/input-group";
import { Kbd } from "@/components/ui/kbd";
import { Segments } from "@/components/page/segments";
import { type RunsFilter, runsHref } from "@/lib/routes";
import { RepositoryPicker } from "./repository-picker";

/** Narrows the list. All of it is in the address; what is only typed narrows the rows in hand until Enter. */
export function SearchField({ filter, onType }: { filter: RunsFilter; onType: (text: string) => void }) {
  const router = useRouter();
  const input = useRef<HTMLInputElement>(null);
  const { state, mine, q } = filter;
  const base = { ...filter, after: undefined, run: undefined };
  useShortcut("/", "Search runs", () => input.current?.select());
  useEffect(() => {
    if (input.current) input.current.value = q ?? "";
  }, [q]);
  const search = (text: string) => {
    if (text === (q ?? "")) return;
    going();
    router.replace(runsHref({ ...base, q: text || undefined }), { scroll: false });
  };
  return (
    <div className="flex flex-wrap items-center gap-2 px-(--gutter) py-3">
      <Segments
        label="Which runs"
        className="max-sm:w-full max-sm:*:flex-1 max-sm:*:justify-center"
        segments={[
          { label: "All", href: runsHref({ ...base, state: undefined, mine: undefined }), current: !state && !mine },
          { label: "Mine", href: runsHref({ ...base, state: undefined, mine: true }), current: Boolean(mine) },
          { label: "Active", href: runsHref({ ...base, state: "active", mine: undefined }), current: state === "active" && !mine },
          { label: "Failed", href: runsHref({ ...base, state: "failed", mine: undefined }), current: state === "failed" && !mine },
        ]}
      />
      <RepositoryPicker filter={base} />
      <form
        role="search"
        action="/runs"
        className="min-w-0 flex-1 sm:max-w-72"
        onSubmit={(event) => {
          event.preventDefault();
          search(input.current!.value.trim());
        }}
      >
        {Object.entries({ repository: filter.repository, state, mine: mine && "1" }).map(([name, value]) => (value ? <input key={name} type="hidden" name={name} value={value} /> : null))}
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
    </div>
  );
}
