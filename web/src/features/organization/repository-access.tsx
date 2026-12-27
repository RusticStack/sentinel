"use client";
import { lazy, Suspense, useState } from "react";
import type { Access, Member, RepositoryGrants } from "@/api/administration";
import { type Column, DataTable } from "@/components/table/data-table";
import { Button } from "@/components/ui/button";
import { SquareTerminalIcon, UserIcon } from "@/components/ui/icons";
import { memberName, roleName } from "./words";

const load = () => import("./repository-access-dialog");
const AccessDialog = lazy(load);

interface GiveAccessProps {
  slug: string;
  repository: string;
  members: Member[];
  complete: boolean;
  /** Null when the controller does not tell. */
  grants: RepositoryGrants["grants"] | null;
}

/** Leads to the question who, and what they may do. */
export function GiveAccess(props: GiveAccessProps) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <Button size="sm" aria-haspopup="dialog" onPointerEnter={load} onFocus={load} onClick={() => setOpen(true)}>
        Set access
      </Button>
      <Suspense fallback={null}>{open ? <AccessDialog {...props} onClose={() => setOpen(false)} /> : null}</Suspense>
    </>
  );
}

const accessWords = (access: Access[]) => [access.includes("run") ? "Read and run" : "Read", access.includes("secrets") ? "set its secrets" : ""].filter(Boolean).join(", ");

/** Those who were given something. Administrators are not among them: they need nothing given. */
export function AccessTable({ slug, repository, members, grants }: { slug: string; repository: string; members: Member[]; grants: RepositoryGrants["grants"] }) {
  const of = new Map(grants.map((each) => [each.user, each.access]));
  const rows = members.filter(({ user, role }) => role !== "admin" && of.get(user)?.length).sort((a, b) => memberName(a).localeCompare(memberName(b), "en", { numeric: true }));
  if (!rows.length) return members.some(({ role }) => role !== "admin") ? <p className="px-(--gutter) pb-4 text-muted-foreground">Nobody else was given access yet.</p> : null;
  const columns: Column<Member>[] = [
    { head: "Name", width: "md:w-[38%]", cell: (member) => <span className="truncate">{memberName(member)}</span> },
    { head: "May here", cell: ({ user, role }) => <>{accessWords(of.get(user)!)}{role === "reader" && of.get(user)!.includes("run") ? <span className="text-faint">, runs only as an operator</span> : null}</> },
    { head: `In ${slug}`, width: "md:w-36", priority: 2, cell: ({ role, kind }) => (kind === "service" ? "Service account" : roleName(role)) },
  ];
  return <DataTable label={`Who was given access to ${repository}`} columns={columns} groups={[{ key: "all", rows }]} rowKey={({ user }) => user} mark={({ kind }) => (kind === "service" ? <SquareTerminalIcon className="text-faint" /> : <UserIcon className="text-faint" />)} />;
}
