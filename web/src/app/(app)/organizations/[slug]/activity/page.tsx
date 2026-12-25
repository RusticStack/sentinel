import type { Metadata } from "next";
import type { Member, OrganizationAudit } from "@/api/administration";
import { beforeOf, Pager } from "@/features/audit/pager";
import { memberNames } from "@/features/audit/names";
import { shortId, utc, words } from "@/lib/format";
import { organizationHref } from "@/lib/places";
import { runHref } from "@/lib/routes";
import { read, required } from "@/server/controller";
import { membersOf, tenantPath } from "@/server/organizations";
import { Link } from "@/ui/link";
import { Load } from "@/ui/load";
import { Nothing, Part } from "@/ui/page";
import { Cell, Name, Row, Table } from "@/ui/table";

export const metadata: Metadata = { title: "Activity" };

const ACTIONS: Record<string, string> = { cancel_run: "Canceled a run", cancel_job: "Canceled a job", rerun_job: "Ran a job again" };
const VIA: Record<string, string> = { session: "Web interface", credential: "API token", oauth: "Connected app", host_local: "Controller's machine" };

export default async function ActivityPage({ params, searchParams }: PageProps<"/organizations/[slug]/activity">) {
  const [{ slug }, { before }] = await Promise.all([params, searchParams]);
  const from = beforeOf(before);
  const [audit, members] = await Promise.all([
    read<OrganizationAudit>(`${tenantPath(slug)}/audit?limit=50${from ? `&before=${from}` : ""}`).then(required),
    membersOf(slug),
  ]);
  const names = memberNames(members.ok ? members.value.members : ([] as Member[]));
  return (
    <Part title="Activity" lead="Who stopped or repeated work. Changes to people and access are in the audit of the platform.">
      <Load of={audit} what={`the activity of ${slug}`}>
        {({ events, next }) => (
          <>
            {events.length ? (
              <Table caption={`Activity in ${slug}, newest first`} columns={["What", "Who", "How", "When"]}>
                {events.map(({ seq, at_ms, action, target, actor, via, client }) => (
                  <Row key={seq}>
                    <Name>
                      <span className="font-normal">
                        {ACTIONS[action] ?? words(action)}{" "}
                        {target?.startsWith("run_") ? (
                          <Link href={runHref(target)} className="font-mono text-small underline">
                            {shortId(target).slice(4)}
                          </Link>
                        ) : target ? (
                          <code className="font-mono text-small text-quiet">{shortId(target)}</code>
                        ) : null}
                      </span>
                    </Name>
                    <Cell label="Who">{actor ? (names.get(actor) ?? shortId(actor)) : "The operator"}</Cell>
                    <Cell label="How">
                      {VIA[via] ?? words(via)}
                      {client ? ` (${client})` : ""}
                    </Cell>
                    <Cell label="When">
                      <time dateTime={new Date(at_ms).toISOString()}>{utc(at_ms)}</time>
                    </Cell>
                  </Row>
                ))}
              </Table>
            ) : (
              <Nothing>{from ? "Nothing older is recorded." : "Nobody has stopped or repeated a run yet."}</Nothing>
            )}
            {events.length ? <Pager newest={from ? organizationHref(slug, "activity") : null} older={next ? organizationHref(slug, "activity", { before: String(next) }) : null} /> : null}
          </>
        )}
      </Load>
    </Part>
  );
}
