import type { Metadata } from "next";
import { Flaky, WINDOWS } from "@/features/history/flaky";
import { HistoryFrame, NoRepository } from "@/features/history/frame";
import { windowOf } from "@/features/history/query";
import { flakyHref } from "@/lib/places";
import { chosenRepository } from "@/server/history";

export const metadata: Metadata = { title: "Flaky tests" };

export default async function FlakyPage({ searchParams }: PageProps<"/history/flaky">) {
  const raw = await searchParams;
  const where = await chosenRepository(raw, flakyHref);
  return (
    <HistoryFrame view="flaky" repo={where?.repo ?? null} reading="Reading the flaky tests">
      {async () => (where ? Flaky({ where, days: windowOf(raw, "days", WINDOWS, "30") }) : <NoRepository />)}
    </HistoryFrame>
  );
}
