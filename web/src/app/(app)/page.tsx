import { redirect } from "next/navigation";
import { parseRunsFilter } from "@/features/feed/query";
import { runsHref } from "@/lib/routes";

export default async function Overview({ searchParams }: PageProps<"/">) {
  const { repo, ...rest } = await searchParams;
  redirect(runsHref(parseRunsFilter({ repository: repo, ...rest })));
}
