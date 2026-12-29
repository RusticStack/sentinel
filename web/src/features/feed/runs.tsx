import type { Route } from "next";
import type { ReactNode } from "react";
import { Problem } from "@/components/page/load";
import { Refresh } from "@/components/shell/changes";
import { Follows } from "@/components/shell/live";
import { buttonVariants } from "@/components/ui/button";
import { Empty } from "@/components/ui/empty";
import { Link } from "@/components/ui/link";
import { type RunsFilter, runsHref } from "@/lib/routes";
import { read, required } from "@/server/controller";
import { scope } from "@/server/scope";
import { Filtered } from "./filters";
import { namesOf } from "./query";
import { readRuns } from "./read";
import { RunList } from "./run-list";

/** The runs that a filter means, on the page `page`. */
export async function runs({ filter, page, none }: { filter: RunsFilter; page: Route; /** What to say of a repository that never ran. */ none?: ReactNode }) {
  const { narrow } = await scope();
  const at = Date.now();
  const feed = await required(await readRuns(read, filter, narrow));
  const follows = filter.repository ? <Follows tenant={filter.repository.split("/")[0]!} /> : null;
  // The filters stand outside of what an answer replaces: somebody may be typing in them when it comes.
  return (
    <>
      {follows}
      <Filtered filter={filter} at={page} narrow={narrow}>
        {!feed.ok ? (
          <Problem fault={feed.error} what="your runs" />
        ) : feed.value.runs.length ? (
          <RunList key={JSON.stringify({ ...filter, narrow })} initial={feed.value} at={at} filter={filter} page={page} narrow={narrow} />
        ) : (
          <>
            <Refresh on={["runs"]} at={at} />
            <Nothing filter={filter} page={page} among={feed.value.among} narrow={narrow} none={none} />
          </>
        )}
      </Filtered>
    </>
  );
}

function Nothing({ filter, page, among, narrow, none }: { filter: RunsFilter; page: Route; among: number | null; narrow: string | null; none: ReactNode }) {
  const names = namesOf(filter);
  const say = (title: string, children: ReactNode, action?: ReactNode) => (
    <Empty title={title} action={action} className="border-t">
      {children}
    </Empty>
  );
  if (names.length === 1 && filter.repository) return none ?? say("No runs yet", "A push starts the first one, where the repository has a pipeline.");
  if (names.length || filter.after) {
    return say(
      "No run matches",
      <>
        The filters are: {names.join(", ") || "older than the oldest run"}.{filter.q && among !== null ? ` No branch has this name, and it is in none of the ${among} newest runs.` : null}
      </>,
      <Link href={page} className={buttonVariants()}>
        Clear filters
      </Link>,
    );
  }
  return say(
    narrow ? `No runs of ${narrow} yet` : "No runs yet",
    narrow ? "Push to one of its repositories, or start a run from the command line. The runs of your other organizations are shown when you choose them at the top of the sidebar." : "Push to a connected repository, or start a run from the command line.",
    <Link href="/organizations" className={buttonVariants({ variant: "primary" })}>
      Connect a repository
    </Link>,
  );
}
