"use client";
import { lazy, Suspense, useState } from "react";
import type { Applications } from "@/api/administration";
import { BusyButton } from "@/components/form/busy-button";
import { useChange, why } from "@/components/form/use-change";
import { type Column, DataTable } from "@/components/table/data-table";
import { Ago } from "@/components/time/elapsed";
import { Button } from "@/components/ui/button";

const Confirm = lazy(() => import("@/components/form/confirm"));

type Application = Applications["pending"][number];

/** The longest wait first, as the controller lists them. */
export function ApplicationTable({ pending }: { pending: Application[] }) {
  const { busy, send, press } = useChange();
  const [rejecting, setRejecting] = useState<Application | null>(null);
  const pathOf = (user: string) => `/api/v1/admin/registrations/${user}`;
  const columns: Column<Application>[] = [
    {
      head: "Name",
      width: "md:w-[24%]",
      cell: ({ display_name, user }) => (
        <span title={`${display_name}, ${user}`} className="truncate">
          {display_name}
        </span>
      ),
    },
    {
      head: "Email address",
      flows: true,
      cell: ({ email, email_verified }) =>
        email ? (
          <>
            <span className="break-all">{email}</span>
            {email_verified ? null : <span className="text-warn md:block md:text-xs"><span className="md:hidden">, </span>Not confirmed: anybody could have typed it</span>}
          </>
        ) : (
          <span className="text-faint">No address</span>
        ),
    },
    { head: "Applied", width: "md:w-32", priority: 2, cell: ({ applied_ms }) => <Ago ms={applied_ms} /> },
    {
      head: "Actions",
      silent: true,
      width: "md:w-44",
      align: "end",
      phone: "side",
      cell: (each) => (
        <span className="-my-1 inline-flex gap-1.5 align-middle">
          <Button variant="ghost" size="sm" aria-haspopup="dialog" onClick={() => setRejecting(each)}>
            Reject<span className="sr-only"> {each.display_name}</span>
          </Button>
          <BusyButton size="sm" busy={busy === each.user} onClick={() => press(each.user, `${pathOf(each.user)}/approve`, { body: {} }, `${each.display_name} can sign in now.`, `${each.display_name} is not approved.`)}>
            Approve<span className="sr-only"> {each.display_name}</span>
          </BusyButton>
        </span>
      ),
    },
  ];
  return (
    <>
      <DataTable label="Applications, oldest first" columns={columns} groups={[{ key: "all", rows: pending }]} rowKey={({ user }) => user} />
      <Suspense fallback={null}>
        {rejecting ? (
          <Confirm
            title={`Reject ${rejecting.display_name}?`}
            action="Reject"
            keep="Decide later"
            leaves
            onConfirm={async () => {
              const result = await send("reject", `${pathOf(rejecting.user)}/reject`, { body: {} }, `${rejecting.display_name} is rejected.`);
              return result.ok ? null : why(result.error);
            }}
            onClose={() => setRejecting(null)}
          >
            <p>This is final. The account can never be approved, not even later.</p>
          </Confirm>
        ) : null}
      </Suspense>
    </>
  );
}
