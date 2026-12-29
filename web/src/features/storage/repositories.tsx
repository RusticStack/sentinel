import type { Storage } from "@/api/administration";
import { type Column, DataTable } from "@/components/table/data-table";
import { buttonVariants } from "@/components/ui/button";
import { FolderGit2Icon } from "@/components/ui/icons";
import { Link } from "@/components/ui/link";
import { days } from "@/lib/amounts";
import { bytes, NONE } from "@/lib/format";
import { organizationHref } from "@/lib/places";

/** What the two parts of every bar here are. */
export const Parts = () => (
  <span className="flex items-center gap-4">
    {[
      ["bg-trace", "Artifacts"],
      ["bg-trace-dim", "Logs"],
    ].map(([look, name]) => (
      <span key={name} className="flex items-center gap-1.5">
        <span className={`size-2 ${look}`} />
        {name}
      </span>
    ))}
  </span>
);

type Row = Storage["repos"][number];
const total = ({ usage }: Row) => usage.artifact_bytes + usage.log_bytes;

/** Who uses the room, the largest first. */
export function StorageByRepository({ slug, repos }: { slug: string; repos: Row[] }) {
  const rows = [...repos].sort((a, b) => total(b) - total(a) || a.name.localeCompare(b.name, "en", { numeric: true }));
  const most = Math.max(1, ...rows.map(total));
  const columns: Column<Row>[] = [
    {
      head: "Repository",
      width: "md:w-[30%]",
      cell: ({ name }) => (
        <span title={name} className="truncate">
          {name}
        </span>
      ),
    },
    {
      head: "Stored",
      cell: (row) => (
        <span className="flex items-center gap-3">
          <span className="md:w-18 md:shrink-0 md:text-right md:text-foreground">
            {bytes(total(row))}
            <span className="md:sr-only">, {bytes(row.usage.log_bytes)} of it logs</span>
          </span>
          {/* Artifacts and logs of one repository, both to the scale of the largest. */}
          <span aria-hidden="true" title={`${bytes(row.usage.artifact_bytes)} artifacts, ${bytes(row.usage.log_bytes)} logs`} className="flex h-1.5 min-w-0 flex-1 gap-px max-md:hidden">
            <span className="bg-trace" style={{ width: `${(100 * row.usage.artifact_bytes) / most}%` }} />
            <span className="bg-trace-dim" style={{ width: `${(100 * row.usage.log_bytes) / most}%` }} />
          </span>
        </span>
      ),
    },
    {
      head: "Shared cache",
      width: "md:w-28",
      align: "end",
      priority: 2,
      cell: ({ usage: { shared_cache_bytes: shared } }) => (
        <>
          {shared === null ? <span className="text-faint max-md:hidden">{NONE}</span> : bytes(shared)}
          <span className="md:sr-only"> {shared === null ? "shared cache not measured yet" : "shared cache"}</span>
        </>
      ),
    },
    {
      head: "Limit",
      width: "md:w-24",
      align: "end",
      cell: (row) => {
        const quota = row.effective.repo_quota_bytes;
        if (!quota) return <span className="text-faint"><span className="max-md:hidden">None</span><span className="md:hidden">no limit of its own</span></span>;
        const full = total(row) >= quota * 0.9;
        return <span className={full ? "text-warn" : ""}><span className="md:hidden">limit </span>{bytes(quota)}</span>;
      },
    },
    {
      head: "Logs, artifacts kept",
      width: "md:w-36",
      priority: 3,
      cell: ({ effective, policy }) => (
        <span className={policy.log_retention_ms === null && policy.artifact_retention_ms === null ? "text-faint" : ""}>
          <span className="md:hidden">logs kept </span>
          {days(effective.log_retention_ms)}, <span className="md:hidden">artifacts </span>
          {days(effective.artifact_retention_ms)}
        </span>
      ),
    },
    {
      head: "Actions",
      silent: true,
      width: "w-24",
      align: "end",
      phone: "side",
      cell: ({ name }) => (
        <Link href={organizationHref(slug, "storage", { edit: name })} className={buttonVariants({ variant: "ghost", size: "sm", className: "-my-1 -mr-2.5 align-middle" })}>
          Limits<span className="sr-only"> of {name}</span>
        </Link>
      ),
    },
  ];
  return <DataTable label={`Storage of the repositories of ${slug}`} columns={columns} groups={[{ key: "all", rows }]} rowKey={({ id }) => id} mark={() => <FolderGit2Icon className="text-faint" />} />;
}
