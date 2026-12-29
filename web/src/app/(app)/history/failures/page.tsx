import type { Metadata } from "next";
import { Failures, WINDOWS } from "@/features/history/failures";
import { HistoryFrame, NoRepository } from "@/features/history/frame";
import { windowOf } from "@/features/history/query";
import { failuresHref } from "@/lib/places";
import { chosenRepository } from "@/server/history";

export const metadata: Metadata = { title: "Failures" };

export default async function FailuresPage({ searchParams }: PageProps<"/history/failures">) {
  const raw = await searchParams;
  const where = await chosenRepository(raw, failuresHref);
  return (
    <HistoryFrame view="failures" repo={where?.repo ?? null} reading="Reading the failures">
      {async () => (where ? Failures({ where, runs: windowOf(raw, "runs", WINDOWS, "100") }) : <NoRepository />)}
    </HistoryFrame>
  );
}
