import type { Metadata } from "next";
import type { OrganizationAudit } from "@/api/administration";
import { Load } from "@/components/page/load";
import { beforeOf, Pager } from "@/components/page/pager";
import { type Column, DataTable } from "@/components/table/data-table";
import { RowLink } from "@/components/table/opens";
import { TableSkeleton } from "@/components/table/skeleton";
import { Ago } from "@/components/time/elapsed";
import { Empty } from "@/components/ui/empty";
import { memberNames } from "@/features/organization/names";
import { OrganizationPage } from "@/features/organization/page";
import { shortId, words } from "@/lib/format";
import { organizationHref } from "@/lib/places";
import { runHref } from "@/lib/routes";
import { read, required } from "@/server/controller";
import { membersOf, tenantPath } from "@/server/organizations";

export const metadata: Metadata = { title: "Activity" };

type Event = OrganizationAudit["events"][number];

const ACTIONS: Record<string, string> = {
  cancel_run: "Canceled a run",
  cancel_job: "Canceled a job",
  rerun_job: "Ran a job again",
  approve_job: "Approved a job",
  refuse_job: "Refused a job",
  open_import: "Opened an import of secrets",
  end_import: "Ended an import of secrets",
  deliver_import: "Secrets came from GitHub Actions",
};
const VIA: Record<string, string> = { session: "Web interface", credential: "API token", oauth: "Connected app", host_local: "On the controller's machine", actions_run: "Run of GitHub Actions" };

export default async function ActivityPage({ params, searchParams }: PageProps<"/organizations/[slug]/activity">) {
  const [{ slug }, { before }] = await Promise.all([params, searchParams]);
  return (
    <OrganizationPage slug={slug} section="activity" title="Activity" facts="Who stopped work, ran it again, let a job go on that asked, or imported secrets." skeleton={<TableSkeleton label="Reading the activity" rows={12} columns={4} />}>
      {() => Events({ slug, from: beforeOf(before) })}
    </OrganizationPage>
  );
}

async function Events({ slug, from }: { slug: string; from: string | null }) {
  const [audit, members] = await Promise.all([read<OrganizationAudit>(`${tenantPath(slug)}/audit?limit=50${from ? `&before=${from}` : ""}`).then(required), membersOf(slug)]);
  const names = memberNames(members.ok ? members.value.members : []);
  const columns: Column<Event>[] = [
    {
      head: "What",
      width: "md:w-[34%]",
      cell: ({ action, target, details }) => {
        const what = ACTIONS[action] ?? words(action);
        return target?.startsWith("run_") ? (
          <RowLink href={runHref(target)} className="underline decoration-line-strong underline-offset-3">{what}</RowLink>
        ) : (
          <>
            <span title={target ?? undefined}>{what}</span>
            {details ? (
              <span className="block text-xs text-muted-foreground wrap-anywhere">
                {details.repository}
                {details.names ? <>: {details.names.length ? <span className="font-mono">{details.names.join(", ")}</span> : "none was stored"}</> : null}
              </span>
            ) : null}
          </>
        );
      },
    },
    {
      head: "Who",
      width: "md:w-[24%]",
      cell: ({ actor }) => {
        const name = actor ? (names.get(actor) ?? (members.ok ? "Somebody who has left" : shortId(actor))) : "The operator";
        return (
          <span title={name} className="block truncate text-foreground">
            {name}
          </span>
        );
      },
    },
    { head: "How", width: "md:w-[26%]", priority: 2, cell: ({ via, client, details }) => <span className="block truncate">{`${VIA[via] ?? words(via)}${details?.run ? ` ${details.run}` : client ? `, ${client}` : ""}`}</span> },
    { head: "When", phone: "side", cell: ({ at_ms }) => <span className="text-muted-foreground"><Ago ms={at_ms} /></span> },
  ];
  return (
    <Load of={audit} what={`the activity of ${slug}`} needs={`It takes the role administrator in ${slug}.`}>
      {({ events, next }) =>
        events.length || from ? (
          <>
            {events.length ? <DataTable label={`Activity in ${slug}, newest first`} columns={columns} groups={[{ key: "all", rows: events }]} rowKey={({ seq }) => String(seq)} opens={({ target }) => (target?.startsWith("run_") ? runHref(target) : null)} /> : null}
            <Pager newest={from ? organizationHref(slug, "activity") : null} older={next ? organizationHref(slug, "activity", { before: String(next) }) : null} />
          </>
        ) : (
          <Empty title="Nothing has been done here yet" className="border-t">
            When somebody cancels a run, runs a job again or imports secrets, it is written down here with their name.
          </Empty>
        )
      }
    </Load>
  );
}
