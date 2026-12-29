import type { Metadata } from "next";
import type { ServiceLog } from "@/api/administration";
import { Load } from "@/components/page/load";
import { type Column, DataTable } from "@/components/table/data-table";
import { TableSkeleton } from "@/components/table/skeleton";
import { Ago } from "@/components/time/elapsed";
import { Empty } from "@/components/ui/empty";
import { PlatformPage } from "@/features/platform/page";
import { read, required } from "@/server/controller";

export const metadata: Metadata = { title: "Service log" };

type Entry = ServiceLog["entries"][number];

const COLUMNS: Column<Entry>[] = [
  { head: "What", flows: true, cell: ({ level, text }) => <span className="break-words">{level === "error" ? <span className="font-medium text-fail">Error: </span> : null}{text}</span> },
  { head: "Event", width: "md:w-[24%]", priority: 2, cell: ({ event }) => <code className="font-mono text-xs break-all">{event}</code> },
  { head: "Times", width: "md:w-20", priority: 2, cell: ({ times, first_ms }) => (times > 1 ? <span>{times.toLocaleString("en")}, first <Ago ms={first_ms} /></span> : "Once") },
  { head: "Last", width: "md:w-32", phone: "side", cell: ({ last_ms }) => <span className="text-muted-foreground"><Ago ms={last_ms} /></span> },
];

export default function ServiceLogPage() {
  return (
    <PlatformPage
      section="log"
      title="Service log"
      facts="Warnings and errors of the controller since it last started. The journal on its machine has everything, also what the web interface says. Each worker has a journal of its own."
      skeleton={<TableSkeleton label="Reading the service log" rows={8} columns={4} />}
    >
      {Entries}
    </PlatformPage>
  );
}

async function Entries() {
  const log = await required(await read<ServiceLog>("/api/v1/admin/service-log"));
  return (
    <Load of={log} what="the service log">
      {({ entries, started_ms, most }) => (
        <>
          <p className="border-t px-(--gutter) py-2.5 text-muted-foreground">
            The controller started <Ago ms={started_ms} />.{entries.length === most ? ` Only the last ${most} are kept.` : null}
          </p>
          {entries.length ? <DataTable label="Warnings and errors, newest first" columns={COLUMNS} groups={[{ key: "all", rows: entries }]} rowKey={({ event, text, first_ms }) => `${event} ${first_ms} ${text}`} /> : <Empty title="No warnings and no errors since then" className="border-t" />}
        </>
      )}
    </Load>
  );
}
