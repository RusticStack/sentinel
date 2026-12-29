"use client";
import { useState } from "react";
import type { Invitation } from "@/api/administration";
import { why } from "@/components/form/use-change";
import { type Column, DataTable } from "@/components/table/data-table";
import { Ago } from "@/components/time/elapsed";
import { Button } from "@/components/ui/button";
import { MailIcon } from "@/components/ui/icons";
import { count, utc } from "@/lib/format";
import { later } from "@/lib/later";
import { ReasonQuestion, useAccessChange } from "./reason";
import { invitationsPath, roleName } from "./words";

const Confirm = later(() => import("@/components/form/confirm"));

const DAY_MS = 86_400_000;
const ENDED: Record<Exclude<Invitation["state"], "pending">, string> = { redeemed: "Accepted", revoked: "Withdrawn", expired: "Expired" };
const invited = ({ email, github_account }: Invitation) => email ?? (github_account ? `GitHub account ${github_account}` : "Anybody with the link");

const left = (ms: number) => (ms >= DAY_MS ? count(Math.floor(ms / DAY_MS), "day") : count(Math.max(1, Math.floor(ms / 3_600_000)), "hour"));

export function InvitationTable({ slug, invitations, now }: { slug: string; invitations: Invitation[]; now: number }) {
  const { send } = useAccessChange();
  const [ending, setEnding] = useState<Invitation | null>(null);
  const columns: Column<Invitation>[] = [
    {
      head: "For",
      width: "md:w-[36%]",
      cell: (invitation) => (
        <span title={invited(invitation)} className={`block truncate ${invitation.state === "pending" ? "" : "font-normal text-muted-foreground"}`}>
          {invited(invitation)}
        </span>
      ),
    },
    { head: "Role", width: "md:w-36", cell: ({ role }) => roleName(role) },
    {
      head: "Repositories",
      priority: 2,
      cell: ({ role, repositories }) =>
        role === "admin" || repositories?.all ? (
          "All"
        ) : repositories ? (
          <span title={`${repositories.names.join(", ")}${repositories.count > repositories.names.length ? ", …" : ""}`} className="block truncate">
            {repositories.count === 1 ? repositories.names[0] : count(repositories.count, "repository", "repositories")}
          </span>
        ) : (
          <span className="text-faint">None yet</span>
        ),
    },
    {
      head: "State",
      cell: ({ state, expires_ms }) =>
        state === "pending" ? (
          <span title={utc(expires_ms)}>{left(expires_ms - now)} left</span>
        ) : state === "expired" ? (
          <>
            Expired <Ago ms={expires_ms} />
          </>
        ) : (
          ENDED[state]
        ),
    },
    {
      head: "Actions",
      silent: true,
      width: "w-32",
      align: "end",
      phone: "side",
      cell: (invitation) =>
        invitation.state === "pending" ? (
          <Button size="sm" variant="ghost" className="-my-1 -mr-2.5" onClick={() => setEnding(invitation)}>
            Withdraw<span className="sr-only"> the invitation of {invited(invitation)}</span>
          </Button>
        ) : null,
    },
  ];
  const pending = invitations.filter(({ state }) => state === "pending");
  const past = invitations.filter(({ state }) => state !== "pending");
  return (
    <>
      <DataTable
        label={`Invitations to ${slug}`}
        columns={columns}
        rowKey={({ id }) => id}
        mark={() => <MailIcon className="text-faint" />}
        groups={[
          { key: "pending", head: "Not used yet", count: pending.length, rows: pending },
          { key: "past", head: "Ended", count: past.length, rows: past },
        ].filter(({ rows }) => rows.length)}
      />
      {ending ? (
        <Confirm
          title={`Withdraw the invitation of ${ending.email || ending.github_account ? invited(ending) : "anybody with the link"}?`}
          action="Withdraw"
          onConfirm={async () => {
            const result = await send("withdraw", `${invitationsPath(slug)}/${ending.id}`, { method: "DELETE" }, "The invitation is withdrawn. Its link no longer works.");
            return result.ok ? null : why(result.error);
          }}
          onClose={() => setEnding(null)}
          question={<ReasonQuestion />}
          leaves
        >
          <p>Its link stops working at once. You can invite the same person again.</p>
        </Confirm>
      ) : null}
    </>
  );
}
