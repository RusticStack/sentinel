import type { Metadata } from "next";
import type { PlatformAudit } from "@/api/administration";
import { Load } from "@/components/page/load";
import { beforeOf, Pager } from "@/components/page/pager";
import { type Column, DataTable } from "@/components/table/data-table";
import { TableSkeleton } from "@/components/table/skeleton";
import { Ago } from "@/components/time/elapsed";
import { Empty } from "@/components/ui/empty";
import { eventWords, isAlarm } from "@/features/platform/events";
import { PlatformPage } from "@/features/platform/page";
import { platformHref } from "@/lib/places";
import { read, required, session } from "@/server/controller";

export const metadata: Metadata = { title: "Audit" };

type Event = PlatformAudit["events"][number];

export default async function AuditPage({ searchParams }: PageProps<"/platform/audit">) {
  const { before } = await searchParams;
  return (
    <PlatformPage section="audit" title="Audit" facts="Sign-ins, and every change to accounts, access, credentials and the platform. Nothing here can be changed or removed." skeleton={<TableSkeleton label="Reading the audit" rows={12} columns={4} />}>
      {() => Events({ from: beforeOf(before) })}
    </PlatformPage>
  );
}

async function Events({ from }: { from: string | null }) {
  const [audit, current] = await Promise.all([read<PlatformAudit>(`/api/v1/admin/audit?limit=50${from ? `&before=${from}` : ""}`).then(required), session()]);
  const me = current.ok ? current.value.me.user : null;
  const columns: Column<Event>[] = [
    { head: "What", width: "md:w-[28%]", cell: ({ event }) => <span className={isAlarm(event) ? "text-warn" : ""}>{eventWords(event)}</span> },
    { head: "By", width: "md:w-[20%]", cell: ({ host_local, actor, actor_name }) => (host_local ? "The controller's machine" : actor ? <Account id={actor} name={actor === me ? "You" : actor_name} /> : <span className="text-faint">Nobody signed in</span>) },
    { head: "About", width: "md:w-[18%]", cell: ({ subject, subject_name }) => (subject ? <Account id={subject} name={subject === me ? "You" : subject_name} /> : null) },
    { head: "Details", flows: true, priority: 2, cell: ({ detail }) => (detail ? <span className="break-words">{detail}</span> : null) },
    { head: "When", width: "md:w-32", phone: "side", cell: ({ at_ms }) => <span className="text-muted-foreground"><Ago ms={at_ms} /></span> },
  ];
  return (
    <Load of={audit} what="the audit">
      {({ events, next }) =>
        events.length || from ? (
          <>
            {events.length ? <DataTable label="Audit, newest first" columns={columns} groups={[{ key: "all", rows: events }]} rowKey={({ seq }) => String(seq)} /> : null}
            <Pager newest={from ? platformHref("audit") : null} older={next ? platformHref("audit", { before: String(next) }) : null} />
          </>
        ) : (
          <Empty title="Nothing is recorded yet" className="border-t" />
        )
      }
    </Load>
  );
}

/** The end of an ID tells two of them apart; the start is a time, which they often share. */
const Account = ({ id, name }: { id: string; name: string | null }) =>
  name ? (
    <span title={id} className="block truncate text-foreground">
      {name}
    </span>
  ) : (
    <code title={id} className="font-mono text-xs">
      {id.length > 12 ? `…${id.slice(-8)}` : id}
    </code>
  );
