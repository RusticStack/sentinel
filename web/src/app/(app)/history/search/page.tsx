import type { Metadata } from "next";
import { HistoryFrame, NoRepository } from "@/features/history/frame";
import { textOf, windowOf } from "@/features/history/query";
import { Search, WINDOWS } from "@/features/history/search";
import { searchLogsHref } from "@/lib/places";
import { chosenRepository } from "@/server/history";

export const metadata: Metadata = { title: "Log search" };

export default async function SearchPage({ searchParams }: PageProps<"/history/search">) {
  const raw = await searchParams;
  const where = await chosenRepository(raw, searchLogsHref);
  const q = textOf(raw, "q", 256);
  return (
    <HistoryFrame view="search" repo={where?.repo ?? null} reading="Searching the logs">
      {async () => (where ? Search({ where, runs: windowOf(raw, "runs", WINDOWS, "20"), q, tooLong: Boolean(raw.q && !q) }) : <NoRepository />)}
    </HistoryFrame>
  );
}
