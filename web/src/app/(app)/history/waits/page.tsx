import type { Metadata } from "next";
import { HistoryFrame, NoRepository } from "@/features/history/frame";
import { windowOf } from "@/features/history/query";
import { Waits, WINDOWS } from "@/features/history/waits";
import { waitsHref } from "@/lib/places";
import { chosenRepository } from "@/server/history";

export const metadata: Metadata = { title: "Waiting" };

export default async function WaitsPage({ searchParams }: PageProps<"/history/waits">) {
  const raw = await searchParams;
  const where = await chosenRepository(raw, waitsHref);
  return (
    <HistoryFrame view="waits" repo={where?.repo ?? null} reading="Reading how long jobs waited">
      {async () => (where ? Waits({ where, runs: windowOf(raw, "runs", WINDOWS, "100") }) : <NoRepository />)}
    </HistoryFrame>
  );
}
