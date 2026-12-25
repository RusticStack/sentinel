import type { Metadata } from "next";
import type { RepositorySync, Sync } from "@/api/work";
import { KeepCurrent } from "@/features/feed/keep-current";
import { count, duration } from "@/lib/format";
import { organizationHref, repositoryHref } from "@/lib/places";
import { read, required } from "@/server/controller";
import { tenantPath } from "@/server/organizations";
import { Link } from "@/ui/link";
import { Load } from "@/ui/load";
import { Nothing, Part } from "@/ui/page";
import { StateMark } from "@/ui/state";
import { Cell, Name, Row, Table } from "@/ui/table";
import { Ago } from "@/ui/time";

export const metadata: Metadata = { title: "GitHub sync" };

/** From here on a check or a delivery that waits is worth a look; most take seconds. */
const LATE_MS = 60_000;

export default async function SyncPage({ params, searchParams }: PageProps<"/organizations/[slug]/sync">) {
  const [{ slug }, { after }] = await Promise.all([params, searchParams]);
  const from = typeof after === "string" && /^repo_[0-9a-zA-Z-]{1,60}$/.test(after) ? after : null;
  const sync = await required(await read<Sync>(`${tenantPath(slug)}/sync?limit=100${from ? `&after=${from}` : ""}`));
  return (
    <Part title="GitHub sync" lead="What has arrived from GitHub and what has been told back to it. A result that waits is not lost: Sentinel keeps trying.">
      <Load of={sync} what={`the sync state of ${slug}`}>
        {({ repos, now_ms, next }) => (
          <>
            {repos.length ? (
              <>
                <div className="mb-3 flex flex-wrap items-center justify-between gap-x-6 gap-y-1">
                  <Summary repos={repos} now={now_ms} />
                  <KeepCurrent label="Keep this list current" />
                </div>
                <Table caption={`GitHub sync of ${slug}`} columns={["Repository", "Results for GitHub", "Refused in 24 hours", "Events from GitHub", "Last told GitHub"]}>
                  {repos.map((repo) => (
                    <Row key={repo.id}>
                      <Name>
                        <Link href={repositoryHref(slug, repo.name)} className="break-all underline">
                          {repo.name}
                        </Link>
                      </Name>
                      <Cell label="Results for GitHub">
                        <Waiting number={repo.pending} what="waiting" since={repo.oldest_pending_ms} now={now_ms} />
                      </Cell>
                      <Cell label="Refused in 24 h">
                        {repo.refused ? (
                          <span className="flex items-start gap-1.5">
                            <StateMark state="failed" className="mt-1 size-4" />
                            <span>
                              {repo.refused}
                              {repo.last_refused_ms ? (
                                <span className="text-quiet">
                                  , last <Ago ms={repo.last_refused_ms} />
                                </span>
                              ) : null}
                            </span>
                          </span>
                        ) : (
                          "None"
                        )}
                      </Cell>
                      <Cell label="Events from GitHub">
                        <Waiting number={repo.open_deliveries} what="not handled yet" since={repo.oldest_delivery_ms} now={now_ms} />
                      </Cell>
                      <Cell label="Last told GitHub">{repo.last_published_ms ? <Ago ms={repo.last_published_ms} /> : "Never"}</Cell>
                    </Row>
                  ))}
                </Table>
              </>
            ) : (
              <Nothing>There is no repository here that you may see.</Nothing>
            )}
            {next || from ? (
              <p className="mt-4 flex gap-4">
                {from ? (
                  <Link href={organizationHref(slug, "sync")} className="underline">
                    First repositories
                  </Link>
                ) : null}
                {next ? (
                  <Link href={organizationHref(slug, "sync", { after: next })} className="underline">
                    More repositories
                  </Link>
                ) : null}
              </p>
            ) : null}
          </>
        )}
      </Load>
    </Part>
  );
}

const late = (since: number | null, now: number) => since !== null && now - since > LATE_MS;

function Summary({ repos, now }: { repos: RepositorySync[]; now: number }) {
  const behind = repos.filter((repo) => late(repo.oldest_pending_ms, now) || late(repo.oldest_delivery_ms, now)).length;
  return <p>{behind ? `${count(behind, "repository is", "repositories are")} more than a minute behind.` : "Nothing is behind."}</p>;
}

function Waiting({ number, what, since, now }: { number: number; what: string; since: number | null; now: number }) {
  if (!number) return "None";
  return (
    <span className="flex items-start gap-1.5">
      <StateMark state={late(since, now) ? "infra_failed" : "queued"} className="mt-1 size-4" />
      <span>
        {number} {what}
        {since === null ? null : <span className="text-quiet">, the oldest for {duration(now - since)}</span>}
      </span>
    </span>
  );
}
