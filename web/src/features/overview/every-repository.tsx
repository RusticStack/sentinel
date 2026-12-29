"use client";
import type { Route } from "next";
import { useDeferredValue, useEffect, useState } from "react";
import type { RepositoriesSummary, RepositorySummary } from "@/api/types";
import { Segments } from "@/components/page/segments";
import { Button } from "@/components/ui/button";
import { Empty } from "@/components/ui/empty";
import { SearchIcon } from "@/components/ui/icons";
import { InputGroup, InputGroupInput } from "@/components/ui/input-group";
import { ALL_REPOSITORIES } from "@/lib/routes";
import { isFailure } from "@/lib/states";
import { Heads, isMixed, Rows } from "./repositories";

/** Fewer than this are found by looking. */
const FILTERED_FROM = 12;
/** The address follows the search field once somebody has stopped typing. */
const WRITTEN_AFTER_MS = 400;

const hrefOf = (org: string | null, q: string) => {
  const query = new URLSearchParams({ ...(org ? { org } : null), ...(q ? { q } : null) });
  return (query.size ? `${ALL_REPOSITORIES}?${query}` : ALL_REPOSITORIES) as Route;
};

/** All of them in three parts: what is broken, what is not, and what has not begun. In each the last used comes first. */
export function EveryRepository({ of: { repositories, total }, org, q }: { of: RepositoriesSummary; org: string | null; q: string }) {
  const [text, setText] = useState(q);
  const wanted = useDeferredValue(text.trim().toLowerCase());
  const href = hrefOf(org, text.trim());
  useEffect(() => {
    if (location.pathname + location.search === href) return;
    const timer = setTimeout(() => history.replaceState(null, "", href), WRITTEN_AFTER_MS);
    return () => clearTimeout(timer);
  }, [href]);

  const sizes = new Map<string, number>();
  for (const { repository } of repositories) sizes.set(repository.tenant, (sizes.get(repository.tenant) ?? 0) + 1);
  const mixed = isMixed(repositories);
  const more = total > repositories.length;
  const matching = repositories.filter(({ repository }) => (!org || repository.tenant === org) && `${repository.tenant}/${repository.name}`.toLowerCase().includes(wanted));
  const failing = (each: RepositorySummary) => each.state !== null && isFailure(each.state);
  const parts = [
    { head: "Failing on the default branch", of: matching.filter(failing) },
    { head: "Not failing", of: matching.filter((each) => each.state !== null && !failing(each)) },
    { head: "No finished run yet", of: matching.filter(({ state }) => state === null) },
  ].filter((part) => part.of.length);

  return (
    <section aria-label="Repositories" className="border-t">
      {repositories.length >= FILTERED_FROM || mixed ? (
        <div className="flex flex-wrap items-center gap-x-4 gap-y-3 px-(--gutter) py-3">
          <InputGroup className="sm:max-w-72">
            <SearchIcon className="size-4 shrink-0" />
            <InputGroupInput type="search" aria-label="Find a repository" placeholder="Find a repository" value={text} onChange={(event) => setText(event.currentTarget.value)} autoComplete="off" spellCheck={false} />
          </InputGroup>
          {mixed ? (
            <Segments
              label="Organization"
              segments={[{ label: "All", href: hrefOf(null, text.trim()), count: more ? undefined : repositories.length, current: !org }, ...[...sizes].map(([slug, count]) => ({ label: slug, href: hrefOf(slug, text.trim()), count: more ? undefined : count, current: org === slug }))]}
            />
          ) : null}
          {more ? (
            <p className="text-xs text-muted-foreground">
              The {repositories.length} last used of {total.toLocaleString("en")}. Jump to finds the others.
            </p>
          ) : null}
        </div>
      ) : null}
      {matching.length ? (
        <>
          <Heads />
          {parts.map(({ head, of }) => (
            <div key={head}>
              {parts.length > 1 ? (
                <h2 className="flex h-8 items-center border-t px-(--gutter) text-xs text-muted-foreground">
                  <span className="font-medium">{head}</span>
                  <span className="ml-2 text-faint">{of.length}</span>
                </h2>
              ) : null}
              <ul aria-label={parts.length > 1 ? head : undefined}>
                <Rows of={of} mixed={mixed && !org} />
              </ul>
            </div>
          ))}
        </>
      ) : (
        <Empty
          title="No repository matches"
          className="border-t"
          action={
            <Button size="sm" onClick={() => setText("")}>
              Clear the search
            </Button>
          }
        >
          No name{org ? ` in ${org}` : ""} has “{text.trim()}” in it.
        </Empty>
      )}
    </section>
  );
}
