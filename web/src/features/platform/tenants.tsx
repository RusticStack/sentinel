"use client";
import type { Route } from "next";
import { lazy, Suspense, useState } from "react";
import type { PlatformTenant } from "@/api/administration";
import { toast } from "@/components/form/messages";
import { useChange, why } from "@/components/form/use-change";
import { type Column, DataTable } from "@/components/table/data-table";
import { RowMenu, useRowMenu } from "@/components/table/row-menu";
import { Ago } from "@/components/time/elapsed";
import { Button } from "@/components/ui/button";
import { EllipsisIcon, LockIcon, PlayIcon, RulerIcon } from "@/components/ui/icons";
import { Link } from "@/components/ui/link";
import { bytes, count } from "@/lib/format";
import { organizationHref } from "@/lib/places";

const Confirm = lazy(() => import("@/components/form/confirm"));

const FILL = { ok: "bg-trace", soft: "bg-warn", hard: "bg-fail" };

export function TenantTable({ tenants }: { tenants: PlatformTenant[] }) {
  const menu = useRowMenu();
  const { send, press } = useChange();
  const [suspending, setSuspending] = useState<string | null>(null);
  const pathOf = (slug: string) => `/api/v1/admin/tenants/${encodeURIComponent(slug)}`;
  const chosen = tenants.find(({ id }) => id === menu.at?.key);

  const columns: Column<PlatformTenant>[] = [
    {
      head: "Name",
      width: "md:w-[30%]",
      cell: ({ slug, active }) =>
        active ? (
          <Link href={organizationHref(slug)} title={slug} className="-my-1 truncate py-1 underline decoration-line-strong hover:decoration-current">
            {slug}
          </Link>
        ) : (
          <span title={slug} className="truncate text-muted-foreground">
            {slug}
          </span>
        ),
    },
    {
      head: "Members",
      width: "md:w-[12%]",
      cell: ({ members, kind }) => (
        <>
          {members.toLocaleString("en")}
          <span className="md:sr-only"> {members === 1 ? "member" : "members"}</span>
          {kind === "personal" && members !== 1 ? <span className="text-warn"> of a personal space</span> : null}
        </>
      ),
    },
    {
      head: "Storage",
      width: "md:w-[36%]",
      cell: ({ usage_bytes, quota_bytes, quota_set, state }) => (
        <span className="flex items-center gap-3">
          {quota_bytes ? (
            <span aria-hidden className="h-1.5 w-24 shrink-0 bg-well outline outline-border max-lg:hidden">
              <span className={`block h-full ${FILL[state]}`} style={{ width: `${Math.min(100, (100 * usage_bytes) / quota_bytes)}%` }} />
            </span>
          ) : (
            <span className="w-24 shrink-0 max-lg:hidden" />
          )}
          <span className="min-w-0 truncate">
            {bytes(usage_bytes)}
            {quota_bytes ? ` of ${bytes(quota_bytes)}` : ", no limit"}
            {state === "ok" ? null : <span className={state === "hard" ? "text-fail" : "text-warn"}>, {state === "hard" ? "full" : "nearly full"}</span>}
            {quota_set && quota_bytes ? <span className="text-faint">, own limit</span> : null}
          </span>
        </span>
      ),
    },
    { head: "Created", priority: 3, phone: "off", cell: ({ created_ms }) => <Ago ms={created_ms} /> },
    {
      head: "Actions",
      silent: true,
      width: "w-14",
      align: "end",
      phone: "menu",
      cell: ({ id, slug }) => (
        <Button variant="ghost" size="icon-sm" className="-my-1 -mr-1.5 align-middle" aria-label={`More about ${slug}`} {...menu.trigger(id)}>
          <EllipsisIcon />
        </Button>
      ),
    },
  ];
  const active = tenants.filter((each) => each.active);
  const groups = [
    { key: "organizations", head: "Organizations", rows: active.filter(({ kind }) => kind === "organization") },
    { key: "personal", head: "Personal spaces", rows: active.filter(({ kind }) => kind === "personal") },
    { key: "suspended", head: "Suspended", note: "Nobody gets in and nothing runs. What is stored stays.", rows: tenants.filter((each) => !each.active) },
  ].filter(({ rows }) => rows.length);

  return (
    <>
      <DataTable label="Organizations by name" columns={columns} groups={groups.map((group) => ({ ...group, count: group.rows.length }))} rowKey={({ id }) => id} />
      <RowMenu
        menu={menu}
        align="end"
        label={`More about ${chosen?.slug}`}
        entries={
          !chosen
            ? []
            : chosen.active
              ? [
                  { kind: "link", label: "Limits of its storage", icon: <RulerIcon className="size-4 text-muted-foreground" />, href: `${organizationHref(chosen.slug, "storage")}#limits-of-${chosen.slug}` as Route },
                  { kind: "line" },
                  { kind: "action", danger: true, label: "Suspend", icon: <LockIcon />, onSelect: () => setSuspending(chosen.slug) },
                ]
              : [
                  {
                    kind: "action",
                    label: "Reactivate",
                    icon: <PlayIcon className="size-4 text-muted-foreground" />,
                    onSelect: () => void press("resume", `${pathOf(chosen.slug)}/reactivate`, { body: {} }, `${chosen.slug} is active again. Its tokens and invitations have to be issued anew.`, `${chosen.slug} is still suspended.`),
                  },
                ]
        }
      />
      <Suspense fallback={null}>
        {suspending ? (
          <Confirm
            title={`Suspend ${suspending}?`}
            action="Suspend"
            keep="Keep it active"
            onConfirm={async () => {
              const result = await send<{ tokens_revoked: number; jobs_canceled: number; jobs_cancel_requested: number }>("suspend", `${pathOf(suspending)}/suspend`, { body: {} });
              if (!result.ok) return why(result.error);
              const { tokens_revoked, jobs_canceled, jobs_cancel_requested } = result.value;
              toast("done", `${suspending} is suspended: ${count(jobs_canceled + jobs_cancel_requested, "job")} stopped, ${count(tokens_revoked, "token")} revoked.`);
              return null;
            }}
            onClose={() => setSuspending(null)}
          >
            <p>Its members lose access at once and its running jobs are canceled. Its tokens and open invitations are revoked for good: reactivating it does not bring them back.</p>
            <p>Runs, logs, artifacts and settings stay.</p>
          </Confirm>
        ) : null}
      </Suspense>
    </>
  );
}
