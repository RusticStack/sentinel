import type { Metadata } from "next";
import { HistoryFrame } from "@/features/history/frame";
import { repositoryOf, textOf, windowOf } from "@/features/history/query";
import { Repositories } from "@/features/history/repositories";
import { Speed, WINDOWS } from "@/features/history/speed";

export const metadata: Metadata = { title: "Speed" };

export default async function SpeedPage({ searchParams }: PageProps<"/history">) {
  const raw = await searchParams;
  const where = repositoryOf(raw);
  return (
    <HistoryFrame view="speed" repo={where?.repo ?? null} reading="Reading the runs">
      {where ? <Speed where={where} runs={windowOf(raw, "runs", WINDOWS, "100")} job={textOf(raw, "job", 128)} pipeline={typeof raw.pipeline === "string" ? raw.pipeline : null} /> : <Repositories />}
    </HistoryFrame>
  );
}
