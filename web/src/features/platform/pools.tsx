"use client";
import { useState } from "react";
import type { Pool } from "@/api/administration";
import { type Column, DataTable } from "@/components/table/data-table";
import { Button } from "@/components/ui/button";
import { count } from "@/lib/format";
import { later } from "@/lib/later";
import { BoundButton } from "../workers/bound";
import { shareWords } from "./shares";

const load = () => import("./pool-dialogs");
const UsersDialog = later(() => load().then((all) => ({ default: all.UsersDialog })));
const CreateDialog = later(() => load().then((all) => ({ default: all.CreateDialog })));
/** More organizations than this are counted, not named. */
const NAMED = 6;

export function PoolTable({ pools }: { pools: Pool[] }) {
  const [changing, setChanging] = useState<string | null>(null);
  // Out of the newest answer, so that the dialog shows what it has just changed.
  const chosen = pools.find(({ id }) => id === changing);
  const columns: Column<Pool>[] = [
    {
      head: "Pool",
      width: "md:w-[24%]",
      cell: ({ name }) => (
        <span title={name} className="truncate">
          {name}
        </span>
      ),
    },
    {
      head: "Workers",
      width: "md:w-[12%]",
      cell: ({ workers }) => (
        <>
          {workers}
          <span className="md:sr-only"> {workers === 1 ? "worker" : "workers"}</span>
        </>
      ),
    },
    {
      head: "Who may use it, and what of each worker is theirs alone",
      flows: true,
      cell: ({ kind, owner, grants, shares }) =>
        kind === "dedicated" ? (
          <>
            <span className="max-md:hidden">Only</span>
            <span className="md:hidden">only</span> <span className="text-foreground">{owner}</span>
          </>
        ) : grants.length ? (
          <span className="break-words">
            {grants.slice(0, NAMED).map((slug, i) => (
              <span key={slug} className={shares[slug] ? "md:block" : undefined}>
                {i ? <span className={shares[slug] ? "md:sr-only" : undefined}>{shares[slug] ? "; " : ", "}</span> : null}
                <span className="text-foreground">{slug}</span>
                {shares[slug] ? `: ${shareWords(shares[slug])}` : ""}
              </span>
            ))}
            {grants.length > NAMED ? ` and ${count(grants.length - NAMED, "other")}` : ""}
          </span>
        ) : (
          <span className="text-warn">Nobody yet, so its workers get no jobs</span>
        ),
    },
    {
      head: "One repository, at most",
      width: "md:w-44",
      cell: ({ id, name, hold_percent }) => (
        <>
          <span className="md:hidden">one repository: </span>
          <BoundButton path={`/api/v1/admin/pools/${id}/bound`} name={name} percent={hold_percent} value={hold_percent >= 100 ? "No bound" : `${hold_percent}%`} />
        </>
      ),
    },
    {
      head: "Actions",
      silent: true,
      width: "md:w-28",
      align: "end",
      phone: "side",
      cell: ({ id, name, kind }) =>
        kind === "dedicated" ? null : (
          <Button size="sm" variant="ghost" className="-my-1 -mr-2.5 align-middle" aria-haspopup="dialog" onPointerEnter={load} onFocus={load} onClick={() => setChanging(id)}>
            Change<span className="sr-only"> who may use {name}</span>
          </Button>
        ),
    },
  ];
  return (
    <>
      <DataTable label="Pools" columns={columns} groups={[{ key: "all", rows: pools }]} rowKey={({ id }) => id} />
      <p className="border-b px-(--gutter) py-3 text-xs text-muted-foreground">So much of each worker the jobs of one repository hold together. The rest stays idle while nobody else needs it; set 100 to switch that off.</p>
      {chosen ? <UsersDialog pool={chosen} onClose={() => setChanging(null)} /> : null}
    </>
  );
}

export function CreatePool({ small }: { small?: boolean }) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <Button variant="primary" size={small ? "sm" : undefined} aria-haspopup="dialog" onPointerEnter={load} onFocus={load} onClick={() => setOpen(true)}>
        Create a pool
      </Button>
      {open ? <CreateDialog onClose={() => setOpen(false)} /> : null}
    </>
  );
}
