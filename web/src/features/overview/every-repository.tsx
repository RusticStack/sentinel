"use client";
import type { Route } from "next";
import { useRouter } from "next/navigation";
import { useEffect, useState, useTransition } from "react";
import type { RepositoriesSummary, Standings } from "@/api/types";
import { BusyButton } from "@/components/form/busy-button";
import { Segments } from "@/components/page/segments";
import { Button } from "@/components/ui/button";
import { Empty } from "@/components/ui/empty";
import { SearchIcon } from "@/components/ui/icons";
import { InputGroup, InputGroupInput } from "@/components/ui/input-group";
import { ALL_REPOSITORIES, MOST_REPOSITORIES } from "@/lib/routes";
import { RepositoryRows, Rows } from "./repositories";

/** Fewer than this are found by looking. */
const FILTERED_FROM = 12;
/** The controller searches once somebody has stopped typing. */
const ASKED_AFTER_MS = 150;
const MORE = 100;

const PARTS: { of: keyof Standings; head: string }[] = [
  { of: "failing", head: "Failing" },
  { of: "not_failing", head: "Not failing" },
  { of: "unnamed", head: "Default branch not known" },
  { of: "none", head: "No finished run yet" },
  { of: "unread", head: "Not used for long, state not read" },
];
const sum = ({ failing, not_failing, unnamed, none, unread }: Standings) => failing + not_failing + unnamed + none + unread;

const hrefOf = (org: string | null, q: string, show?: number) => {
  const query = new URLSearchParams({ ...(org ? { org } : null), ...(q ? { q } : null), ...(show ? { show: String(show) } : null) });
  return (query.size ? `${ALL_REPOSITORIES}?${query}` : ALL_REPOSITORIES) as Route;
};

/** All of them in parts: what is broken, what is not, and what has not begun. In each the last used comes first. */
export function EveryRepository({ of, org, q, chosen }: { of: RepositoriesSummary; org: string | null; q: string; /** The organizations the reader looks at. */ chosen: string[] }) {
  const router = useRouter();
  const [text, setText] = useState(q);
  const [searching, search] = useTransition();
  const [reading, read] = useTransition();
  const wanted = text.trim();
  useEffect(() => {
    if (wanted === q) return;
    const timer = setTimeout(() => search(() => router.replace(hrefOf(org, wanted), { scroll: false })), ASKED_AFTER_MS);
    return () => clearTimeout(timer);
  }, [wanted, q, org, router]);

  const { repositories, total, standing } = of;
  const organizations = (of.organizations ?? []).filter(({ tenant }) => chosen.includes(tenant));
  const everything = organizations.reduce((all, each) => all + sum(each), 0);
  const mixed = organizations.length > 1;
  // The rows come in the order of the parts, so the counts say where one ends, also behind the last row.
  let from = 0;
  const parts = PARTS.map((part) => {
    const all = standing?.[part.of] ?? 0;
    const rows = repositories.slice(from, from + all);
    from += all;
    return { ...part, all, rows };
  }).filter(({ all }) => all);

  return (
    <section aria-label="Repositories" className="border-t">
      {everything >= FILTERED_FROM || mixed || q ? (
        <div className="flex flex-wrap items-center gap-x-4 gap-y-3 px-(--gutter) py-3">
          <InputGroup className="sm:max-w-72">
            <SearchIcon className="size-4 shrink-0" />
            <InputGroupInput type="search" aria-label="Find a repository" placeholder="Find a repository" value={text} onChange={(event) => setText(event.currentTarget.value)} autoComplete="off" spellCheck={false} />
          </InputGroup>
          {mixed ? (
            <Segments
              label="Organization"
              segments={[{ label: "All", href: hrefOf(null, wanted), count: everything, current: !org }, ...organizations.map((each) => ({ label: each.tenant, href: hrefOf(each.tenant, wanted), count: sum(each), current: org === each.tenant }))]}
            />
          ) : null}
          <p role="status" className="text-xs text-muted-foreground">
            {q && total ? `${total.toLocaleString("en")} with “${q}” in the name` : ""}
          </p>
        </div>
      ) : null}
      {total ? (
        <div aria-busy={searching || undefined}>
          <RepositoryRows of={repositories}>
            {(shown) => parts.map(({ of, head, all, rows }) =>
            rows.length ? (
              <div key={of}>
                {parts.length > 1 ? (
                  <h2 className="flex h-8 items-center border-t px-(--gutter) text-xs text-muted-foreground">
                    <span className="font-medium">{head}</span>
                    <span className="ml-2 text-faint">{all.toLocaleString("en")}</span>
                  </h2>
                ) : null}
                <ul aria-label={parts.length > 1 ? head : undefined}>
                  <Rows of={rows} mixed={mixed && !org} shown={shown} />
                </ul>
              </div>
            ) : null,
          )}
          </RepositoryRows>
          {total > repositories.length ? (
            <div className="flex items-center gap-3 px-(--gutter) py-3 text-muted-foreground">
              {repositories.length < MOST_REPOSITORIES ? <BusyButton size="sm" busy={reading} onClick={() => read(() => router.replace(hrefOf(org, q, repositories.length + MORE), { scroll: false }))}>
                {reading ? "Reading…" : `Show ${Math.min(MORE, total - repositories.length)} more`}
              </BusyButton> : null}
              <p>
                {repositories.length.toLocaleString("en")} of {total.toLocaleString("en")}
                {repositories.length < MOST_REPOSITORIES ? "" : ". Find the others by name."}
              </p>
            </div>
          ) : null}
        </div>
      ) : (
        <Empty
          title={q ? "No repository matches" : `${org} has no repository yet`}
          className="border-t"
          action={
            q ? (
              <Button size="sm" onClick={() => setText("")}>
                Clear the search
              </Button>
            ) : undefined
          }
        >
          {q ? `No name${org ? ` in ${org}` : ""} has “${q}” in it.` : "The other organizations have some."}
        </Empty>
      )}
    </section>
  );
}
