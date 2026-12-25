import type { Metadata } from "next";
import { Suspense } from "react";
import type { RepositoryMatches } from "@/api/work";
import { HistoryPage, RepositoryForm, WindowField } from "@/features/history/frame";
import { searchPath } from "@/features/history/matches";
import { repositoryOf, textOf, windowOf } from "@/features/history/query";
import { Results } from "@/features/history/results";
import { read, required } from "@/server/controller";
import { repositoryPath } from "@/server/organizations";
import { Field } from "@/ui/field";
import { Load, Skeleton } from "@/ui/load";
import { Nothing } from "@/ui/page";

export const metadata: Metadata = { title: "Log search" };

const WINDOWS = ["5", "10", "20", "50", "100"];

export default async function SearchPage({ searchParams }: PageProps<"/history/search">) {
  const raw = await searchParams;
  const where = repositoryOf(raw);
  const runs = windowOf(raw, "runs", WINDOWS, "20");
  const q = textOf(raw, "q", 256);
  return (
    <HistoryPage view="search" title="Log search" repo={where?.repo ?? null}>
      <RepositoryForm action="/history/search" label="Search logs" submit="Search" repo={where?.repo ?? null}>
        <Field label="Text" hint="Found exactly as written, upper and lower case included." className="w-full sm:w-80" error={raw.q && !q ? "Use at most 256 bytes of text." : undefined}>
          {(wiring) => <input key={q} {...wiring} name="q" type="search" required defaultValue={q} autoComplete="off" autoCapitalize="none" spellCheck={false} maxLength={256} className="field" />}
        </Field>
        <WindowField label="In the newest runs" name="runs" value={runs} options={WINDOWS.map((value) => ({ value, label: value }))} />
      </RepositoryForm>
      <div className="mt-6">
        {where && q ? (
          <Suspense key={`${where.repo} ${runs} ${q}`} fallback={<Skeleton className="h-96" label="Searching the logs" />}>
            <Found repository={repositoryPath(where.tenant, where.name)} q={q} runs={runs} />
          </Suspense>
        ) : (
          <Nothing>Search the logs of a repository's newest runs for a piece of text, such as an error message. Only the newest attempt of each job is searched.</Nothing>
        )}
      </div>
    </HistoryPage>
  );
}

async function Found({ repository, q, runs }: { repository: string; q: string; runs: string }) {
  const found = await required(await read<RepositoryMatches>(searchPath(repository, q, runs, null)));
  return (
    <Load of={found} what="the search results">
      {(first) => <Results repository={repository} q={q} runs={runs} first={first} />}
    </Load>
  );
}
