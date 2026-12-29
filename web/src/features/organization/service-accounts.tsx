"use client";
import { lazy, Suspense, useState } from "react";
import type { Member, MemberAccess } from "@/api/administration";
import type { Grant } from "@/api/types";
import { useChange, why } from "@/components/form/use-change";
import { type Column, DataTable } from "@/components/table/data-table";
import { RowLink } from "@/components/table/opens";
import { Ago } from "@/components/time/elapsed";
import { Button } from "@/components/ui/button";
import { FolderGit2Icon, KeyRoundIcon, SquareTerminalIcon } from "@/components/ui/icons";
import { DAY, days } from "@/lib/amounts";
import { useOverTime } from "@/lib/clock";
import { count, shortId, utc } from "@/lib/format";
import { serviceAccountHref } from "@/lib/places";
import { namedRepositoryHref } from "@/lib/routes";
import type { ServiceQuestion } from "./service-dialogs";
import { SOON, scopeWords } from "./service-words";
import { accessWords, memberName, roleName } from "./words";

const load = () => import("./service-dialogs");
const Dialogs = lazy(load);
const Confirm = lazy(() => import("@/components/form/confirm"));

/** A button that leads to one of the questions about service accounts. */
export function AskService({ label, primary, size, ...question }: ServiceQuestion & { label: string; primary?: boolean; size?: "sm" }) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <Button variant={primary ? "primary" : "secondary"} size={size} aria-haspopup="dialog" onPointerEnter={load} onFocus={load} onClick={() => setOpen(true)}>
        {label}
      </Button>
      <Suspense fallback={null}>{open ? <Dialogs {...question} onClose={() => setOpen(false)} /> : null}</Suspense>
    </>
  );
}

const HOUR = 3_600_000;

/** "in 12 days". `at`: when the server read the page. */
function Until({ ms, at }: { ms: number; at: number }) {
  const hours = useOverTime((now) => Math.max(0, Math.ceil((ms - now) / HOUR)), true, at);
  return (
    <time dateTime={new Date(ms).toISOString()} title={utc(ms)} className={hours * HOUR <= SOON ? "text-warn" : ""}>
      {hours ? `in ${hours < 48 ? `${hours} h` : days(Math.floor(hours / 24) * DAY)}` : "now"}
    </time>
  );
}

const works = (grant: Grant, at: number) => !grant.revoked && grant.expires_ms > at;
const latest = (grants: Grant[]) => Math.max(0, ...grants.map(({ last_used_ms }) => last_used_ms ?? 0));

interface Account {
  member: Member;
  /** Missing where they were not read. */
  grants?: Grant[];
}

export function ServiceAccountTable({ slug, accounts, at }: { slug: string; accounts: Account[]; at: number }) {
  const columns: Column<Account>[] = [
    {
      head: "Name",
      width: "md:w-[34%]",
      cell: ({ member }) => (
        <span className="flex min-w-0 items-center gap-2">
          <RowLink href={serviceAccountHref(slug, member.user)} title={memberName(member)} className="-my-1 truncate py-1">
            {memberName(member)}
          </RowLink>
          {member.active ? null : <span className="shrink-0 font-normal text-warn">suspended</span>}
        </span>
      ),
    },
    { head: "Role", width: "md:w-28", phone: "side", cell: ({ member }) => <span className="text-muted-foreground">{roleName(member.role)}</span> },
    {
      head: "Tokens",
      cell: ({ grants }) => {
        if (!grants) return null;
        const live = grants.filter((grant) => works(grant, at));
        return live.length ? count(live.length, "token") : <span className="text-warn">{grants.length ? "None that works" : "None yet"}</span>;
      },
    },
    {
      head: "Last used",
      width: "md:w-36",
      cell: ({ grants }) =>
        !grants?.length ? null : latest(grants) ? (
          <>
            <span className="md:hidden">used </span>
            <Ago ms={latest(grants)} />
          </>
        ) : (
          <span className="text-faint">Never<span className="md:hidden"> used</span></span>
        ),
    },
    {
      head: "Next one ends",
      width: "md:w-36",
      priority: 2,
      cell: ({ grants }) => {
        const live = grants?.filter((grant) => works(grant, at)) ?? [];
        return live.length ? (
          <>
            <span className="md:hidden">ends </span>
            <Until ms={Math.min(...live.map(({ expires_ms }) => expires_ms))} at={at} />
          </>
        ) : null;
      },
    },
  ];
  return <DataTable label={`Service accounts of ${slug}`} columns={columns} groups={[{ key: "all", rows: accounts }]} rowKey={({ member }) => member.user} opens={({ member }) => serviceAccountHref(slug, member.user)} mark={() => <SquareTerminalIcon className="text-faint" />} />;
}

export function Tokens({ account, grants, repositories, at }: { account: string; grants: Grant[]; /** Names by ID. */ repositories: Record<string, string>; at: number }) {
  const { send } = useChange();
  const [revoking, setRevoking] = useState<Grant | null>(null);
  const nameOf = (grant: Grant) => grant.name ?? shortId(grant.id);
  const columns: Column<Grant>[] = [
    {
      head: "Name",
      width: "md:w-[24%]",
      cell: (grant) => (
        <span title={nameOf(grant)} className={`truncate ${works(grant, at) ? "" : "font-normal text-muted-foreground"}`}>
          {nameOf(grant)}
        </span>
      ),
    },
    {
      head: "May",
      flows: true,
      cell: ({ scope, repo }) => (
        <>
          {scopeWords(scope)}
          <span className="md:hidden">, </span>
          <span className="md:block md:text-xs md:text-faint md:first-letter:uppercase">{repo ? `only in ${repositories[repo] ?? shortId(repo)}` : "in every repository it is given"}</span>
        </>
      ),
    },
    {
      head: "Last used",
      width: "md:w-28",
      flows: true,
      cell: ({ last_used_ms }) =>
        last_used_ms ? (
          <>
            <span className="md:hidden">used </span>
            <Ago ms={last_used_ms} />
          </>
        ) : (
          <span className="text-faint">Never<span className="md:hidden"> used</span></span>
        ),
    },
    {
      head: "Ends",
      width: "md:w-24",
      flows: true,
      cell: (grant) =>
        works(grant, at) ? (
          <>
            <span className="md:hidden">ends </span>
            <Until ms={grant.expires_ms} at={at} />
          </>
        ) : grant.revoked ? (
          "Revoked"
        ) : (
          "Ran out"
        ),
    },
    {
      head: "Actions",
      silent: true,
      width: "w-24",
      align: "end",
      phone: "side",
      cell: (grant) =>
        works(grant, at) ? (
          <Button variant="ghost" size="sm" className="-my-1 -mr-2.5 align-middle" onClick={() => setRevoking(grant)}>
            Revoke<span className="sr-only"> {nameOf(grant)}</span>
          </Button>
        ) : null,
    },
  ];
  const live = grants.filter((grant) => works(grant, at));
  const over = grants.filter((grant) => !works(grant, at));
  return (
    <>
      <DataTable
        label={`Tokens of ${account}`}
        columns={columns}
        groups={[
          { key: "live", rows: live },
          { key: "over", head: "No longer work", count: over.length, rows: over },
        ].filter(({ rows }) => rows.length)}
        rowKey={({ id }) => id}
        mark={() => <KeyRoundIcon className="text-faint" />}
      />
      <Suspense fallback={null}>
        {revoking ? (
          <Confirm
            title={`Revoke ${nameOf(revoking)}?`}
            action="Revoke token"
            onConfirm={async () => {
              const result = await send("revoke", `/api/v1/grants/${revoking.id}`, { method: "DELETE" }, `${nameOf(revoking)} no longer works.`);
              return result.ok ? null : why(result.error);
            }}
            onClose={() => setRevoking(null)}
          >
            <p>Whatever uses it loses access at once{revoking.last_used_ms ? <>; it was last used <Ago ms={revoking.last_used_ms} /></> : null}. The machine then needs a new token.</p>
          </Confirm>
        ) : null}
      </Suspense>
    </>
  );
}

export function ServiceRepositoryTable({ slug, account, repos }: { slug: string; account: string; repos: MemberAccess["repositories"] }) {
  const columns: Column<MemberAccess["repositories"][number]>[] = [
    {
      head: "Repository",
      width: "md:w-[50%]",
      cell: ({ name }) => (
        <RowLink href={namedRepositoryHref(slug, name, "settings")} title={name} className="-my-1 truncate py-1">
          {name}
        </RowLink>
      ),
    },
    { head: "May", cell: ({ access }) => accessWords(access) },
  ];
  return <DataTable label={`Repositories of ${account}`} columns={columns} groups={[{ key: "all", rows: repos }]} rowKey={({ name }) => name} opens={({ name }) => namedRepositoryHref(slug, name, "settings")} mark={() => <FolderGit2Icon className="text-faint" />} />;
}
