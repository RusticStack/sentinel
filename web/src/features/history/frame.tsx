import Form from "next/form";
import type { Route } from "next";
import type { ReactNode } from "react";
import { PageHead } from "@/components/page/page-head";
import { SectionLinks } from "@/components/page/section-links";
import { TopBar } from "@/components/shell/top-bar";
import { TableSkeleton } from "@/components/table/skeleton";
import { Button } from "@/components/ui/button";
import { Empty } from "@/components/ui/empty";
import { Input } from "@/components/ui/input";
import { ChosenSelect } from "./chosen-select";
import { Skeleton } from "@/components/ui/skeleton";
import { count } from "@/lib/format";
import { durationsHref, failuresHref, flakyHref, searchLogsHref, waitsHref } from "@/lib/places";
import { repositoryNames } from "@/server/history";
import { type Contents, Soon } from "@/server/soon";

const VIEWS = { speed: ["Speed", durationsHref], failures: ["Failures", failuresHref], flaky: ["Flaky tests", flakyHref], waits: ["Waiting", waitsHref], search: ["Log search", searchLogsHref] } as const;

/** One question on each page. The repository stays the same when the reader goes from one to the next. */
export function HistoryFrame({ view, repo, reading, children }: { view: keyof typeof VIEWS; repo: string | null; /** What is read meanwhile: "Reading the runs". */ reading: string; children: Contents }) {
  const sections = Object.values(VIEWS).map(([label, href]) => ({ label, href: href({ repo }) }));
  return (
    <>
      <TopBar page="History" />
      <SectionLinks label="History" sections={sections} current={VIEWS[view][1]({ repo })} />
      <Soon key={repo} fallback={<HistorySkeleton label={reading} />}>
        {children}
      </Soon>
    </>
  );
}

const HistorySkeleton = ({ label }: { label: string }) => (
  <>
    <div aria-hidden="true" className="px-(--gutter) pt-6 pb-4">
      <Skeleton className="h-6 w-96 max-w-full" />
      <Skeleton className="mt-2 h-4 w-80 max-w-full" />
      <Skeleton className="mt-5 h-7 w-72 max-w-full" />
    </div>
    <TableSkeleton label={label} rows={8} />
  </>
);

export const NoRepository = () => (
  <>
    <PageHead title="There is no repository yet" />
    <Empty title="What its runs took, what failed and which tests are flaky will be here once one is connected and has run." className="border-t" />
  </>
);

/** With more names than this a field that filters them finds one sooner than a list. */
const MOST_LISTED = 30;

/** A plain form, so that every view is an address. `children` are the fields of one view beside the repository. */
export async function Filters({ action, repo, fixed, label = "What to look at", submit = "Show", children }: { action: Route; repo: string; /** The page is about this repository alone. */ fixed?: boolean; /** Where a page has two of these. */ label?: string; submit?: string; children?: ReactNode }) {
  const names = fixed ? [] : await repositoryNames();
  const all = names.includes(repo) ? names : [repo, ...names];
  // Every field shows what was chosen by itself, and the button is there for the keyboard.
  const needless = submit === "Show" && all.length <= MOST_LISTED;
  return (
    <Form action={action} role="search" aria-label={label} className="flex flex-wrap items-center gap-2 px-(--gutter) pb-4">
      {fixed ? null : all.length > MOST_LISTED ? (
        <>
          <Input key={repo} name="repo" list="repositories" aria-label="Repository" required defaultValue={repo} pattern="[^\/\s]+\/[^\/\s]+" title="organization/repository" autoComplete="off" spellCheck={false} className="w-64! max-sm:w-full!" />
          <datalist id="repositories">
            {all.map((name) => (
              <option key={name} value={name} />
            ))}
          </datalist>
        </>
      ) : (
        <ChosenSelect key={repo} name="repo" aria-label="Repository" defaultValue={repo} className="max-sm:w-full">
          {all.map((name) => (
            <option key={name}>{name}</option>
          ))}
        </ChosenSelect>
      )}
      {children}
      <Button type="submit" className={needless ? "sr-only focus-visible:not-sr-only" : undefined}>
        {submit}
      </Button>
    </Form>
  );
}

export function WindowSelect({ name, label, value, options, of }: { name: string; label: string; value: string; options: readonly string[]; /** "run", "day". */ of: string }) {
  return (
    <ChosenSelect key={value} name={name} aria-label={label} defaultValue={value}>
      {options.map((n) => (
        <option key={n} value={n}>
          Last {n === "1" ? of : count(Number(n), of)}
        </option>
      ))}
    </ChosenSelect>
  );
}
