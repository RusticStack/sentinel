import type { Delivery } from "@/api/sources";
import { type Column, DataTable } from "@/components/table/data-table";
import { Ago, At } from "@/components/time/elapsed";
import { GitBranchIcon, GitPullRequestIcon } from "@/components/ui/icons";
import { Link } from "@/components/ui/link";
import { refName } from "@/lib/format";
import { runHref } from "@/lib/routes";
import { outcomeOf } from "./source-words";

const columns: Column<Delivery>[] = [
  {
    head: "What came",
    width: "md:w-[38%]",
    cell: ({ subject, event }) => (
      <span title={subject ?? undefined} className="truncate">
        {subject ?? event.replaceAll("_", " ")}
      </span>
    ),
  },
  {
    head: "Where",
    width: "md:w-[14%]",
    priority: 2,
    cell: ({ ref, sha }) =>
      ref ? (
        <span title={sha ? `${ref} at ${sha}` : ref} className="block truncate">
          {/^refs\/pull\/(\d+)\//.exec(ref)?.[1] ? `#${/^refs\/pull\/(\d+)\//.exec(ref)![1]}` : refName(ref)}
        </span>
      ) : null,
  },
  { head: "When", width: "md:w-28", cell: ({ received_ms }) => <Ago ms={received_ms} /> },
  {
    head: "Became",
    cell: (delivery) =>
      delivery.run ? (
        <>
          <Link href={runHref(delivery.run)} className="text-foreground underline decoration-line-strong">
            A run
          </Link>
          {delivery.reason ? <span className="text-warn">. {outcomeOf(delivery)}</span> : null}
        </>
      ) : (
        <span className={delivery.state === "failed" ? "text-fail" : ""}>
          {outcomeOf(delivery)}
          {delivery.next_attempt_ms && delivery.detail ? (
            <>
              , tried again <At ms={delivery.next_attempt_ms} />
            </>
          ) : null}
          {delivery.detail ? (
            <>
              <span className="md:hidden">: </span>
              <code title={delivery.detail} className="font-mono text-xs break-words text-muted-foreground md:mt-0.5 md:line-clamp-3 md:whitespace-pre-wrap">
                {delivery.detail}
              </code>
            </>
          ) : null}
        </span>
      ),
  },
];

/** What each push or webhook became. The section after it draws the line under its last row. */
export const DeliveryTable = ({ name, deliveries }: { name: string; deliveries: Delivery[] }) => (
  <div className="-mb-px">
  <DataTable label={`Events of ${name}`} columns={columns} groups={[{ key: "all", rows: deliveries }]} rowKey={({ id }) => id} mark={({ event }) => (event.startsWith("pull_request") ? <GitPullRequestIcon className="text-faint" /> : <GitBranchIcon className="text-faint" />)} />
  </div>
);
