import { type Column, DataTable } from "@/components/table/data-table";
import { RowLink } from "@/components/table/opens";
import { Building2Icon, FolderGit2Icon } from "@/components/ui/icons";
import { bytes, NONE } from "@/lib/format";
import { platformHref } from "@/lib/places";

export interface StorageUser {
  name: string;
  logs: number;
  /** With uploads that are not finished. */
  artifacts: number;
  /** Null when it was not measured yet. */
  shared: number | null;
}

const sum = ({ logs, artifacts, shared }: StorageUser) => logs + artifacts + (shared ?? 0);
const PARTS = [
  ["Artifacts", "bg-trace", "artifacts"],
  ["Logs", "bg-trace-dim", "logs"],
  ["Shared cache", "hatch", "shared"],
] as const;

export const UsersLegend = () => (
  <span className="flex items-center gap-4 max-md:hidden">
    {PARTS.map(([name, look]) => (
      <span key={name} className="flex items-center gap-1.5">
        <span className={`size-2 ${look}`} />
        {name}
      </span>
    ))}
  </span>
);

/** Who takes the room on the controller, in the order given: the largest first. */
export function UsersTable({ label, of, users }: { label: string; of: "organizations" | "repositories"; users: StorageUser[] }) {
  const most = Math.max(1, ...users.map(sum));
  const amount = (value: number | null, what: string) => (
    <>
      {value === null ? <span className="text-faint max-md:hidden">{NONE}</span> : bytes(value)}
      <span className="md:sr-only"> {value === null ? `${what} not measured yet` : what}</span>
    </>
  );
  const columns: Column<StorageUser>[] = [
    {
      head: of === "organizations" ? "Organization" : "Repository",
      width: "md:w-[26%]",
      cell: ({ name }) =>
        of === "organizations" ? (
          <RowLink href={platformHref("storage", { organization: name })} title={name} className="-my-1 truncate py-1">
            {name}
          </RowLink>
        ) : (
          <span title={name} className="truncate">
            {name}
          </span>
        ),
    },
    {
      head: "Together",
      phone: "side",
      cell: (user) => (
        <span className="flex items-center gap-3">
          <span className="text-foreground md:w-18 md:shrink-0 md:text-right">{bytes(sum(user))}</span>
          <span aria-hidden="true" className="flex h-1.5 min-w-0 flex-1 gap-px max-md:hidden">
            {PARTS.map(([name, look, key]) => (
              <span key={name} className={look} style={{ width: `${(100 * (user[key] ?? 0)) / most}%` }} />
            ))}
          </span>
        </span>
      ),
    },
    { head: "Artifacts", width: "md:w-24", align: "end", cell: ({ artifacts }) => amount(artifacts, "artifacts") },
    { head: "Logs", width: "md:w-24", align: "end", cell: ({ logs }) => amount(logs, "logs") },
    { head: "Shared cache", width: "md:w-28", align: "end", cell: ({ shared }) => amount(shared, "shared cache") },
  ];
  const Icon = of === "organizations" ? Building2Icon : FolderGit2Icon;
  return <DataTable label={label} columns={columns} groups={[{ key: "all", rows: users }]} rowKey={({ name }) => name} mark={() => <Icon className="text-faint" />} opens={of === "organizations" ? ({ name }) => platformHref("storage", { organization: name }) : undefined} />;
}
