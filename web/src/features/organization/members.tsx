"use client";
import { lazy, Suspense, useDeferredValue, useEffect, useRef, useState } from "react";
import type { Member, Role } from "@/api/administration";
import { why } from "@/components/form/use-change";
import { toast } from "@/components/form/messages";
import { type Column, DataTable } from "@/components/table/data-table";
import { Button, buttonVariants } from "@/components/ui/button";
import { Empty } from "@/components/ui/empty";
import { ChevronDownIcon, CopyIcon, EllipsisIcon, EyeIcon, FolderGit2Icon, KeyRoundIcon, LogOutIcon, SearchIcon, SquareTerminalIcon, Trash2Icon, UserIcon } from "@/components/ui/icons";
import { InputGroup, InputGroupInput } from "@/components/ui/input-group";
import { Link } from "@/components/ui/link";
import { MenuButton, type MenuEntry } from "@/components/ui/menu-button";
import { Ago } from "@/components/time/elapsed";
import { day } from "@/lib/format";
import { memberHref, serviceAccountHref } from "@/lib/places";

import { ReasonQuestion, useAccessChange } from "./reason";
import { memberName, memberPath, ROLES, roleName } from "./words";

const Confirm = lazy(() => import("@/components/form/confirm"));
const GiveRepositories = lazy(() => import("./give-repositories"));

const NOW: Record<Role, string> = { reader: "a reader", operator: "an operator", admin: "an administrator" };
const RANK: Record<Role, number> = { admin: 0, operator: 1, reader: 2 };

/** Fewer people than this are found by looking. */
const FILTERED_FROM = 12;
/** Rows drawn at once. */
const PAGE = 100;

interface MemberTableProps {
  slug: string;
  members: Member[];
  me: string | null;
  q: string;
}

export function MemberTable({ slug, members, me, q }: MemberTableProps) {
  const { busy, send, press } = useAccessChange();
  const [asking, setAsking] = useState<{ member: Member; role: Role | null } | null>(null);
  const [giving, setGiving] = useState<Member | null>(null);
  const [text, setText] = useState(q);
  const [drawn, setDrawn] = useState(PAGE);
  const wanted = useDeferredValue(text.trim().toLowerCase());

  // A new role moves the row to another group, which takes the button that had the focus out of the page.
  const moved = useRef<string | null>(null);
  useEffect(() => {
    if (moved.current && document.activeElement === document.body) document.getElementById(`role-${moved.current}`)?.focus();
    moved.current = null;
  }, [members]);

  const setRole = (member: Member, next: Role) => [memberPath(slug, member.user), { method: "PUT" as const, body: { role: next } }, `${memberName(member)} is now ${NOW[next]}.`] as const;
  function choose(member: Member, next: Role) {
    if (next === member.role) return;
    if (member.user === me && member.role === "admin") return setAsking({ member, role: next });
    moved.current = member.user;
    const [path, options, text] = setRole(member, next);
    const back = () => {
      const [, was, said] = setRole(member, member.role);
      void press(member.user, path, was, said, `${memberName(member)} is still ${NOW[next]}.`);
    };
    void press(member.user, path, options, { text, undo: back }, `The role of ${memberName(member)} did not change.`);
  }

  const synced = members.some(({ source }) => source === "github");
  const columns: Column<Member>[] = [
    {
      head: "Name",
      width: synced ? "md:w-[24%]" : "md:w-[28%]",
      cell: (member) => {
        const name = memberName(member);
        return (
          <span className="flex min-w-0 items-center gap-2">
            <Link href={member.kind === "service" ? serviceAccountHref(slug, member.user) : memberHref(slug, member.user)} title={name} className={`-my-1 truncate py-1 decoration-line-strong hover:underline ${member.active ? "" : "text-muted-foreground"}`}>
              {name}
            </Link>
            {member.user === me ? <span className="shrink-0 font-normal text-faint">you</span> : null}
            {member.active ? null : <span className="shrink-0 font-normal text-warn max-md:hidden">suspended</span>}
          </span>
        );
      },
    },
    {
      head: "Sign-in",
      width: synced ? "md:w-[18%]" : "md:w-[22%]",
      cell: ({ username, kind, active }) => (
        <span className="flex min-w-0">
          {username ? (
            <span title={username} className="truncate font-mono text-xs">
              {username}
            </span>
          ) : (
            <span className="text-faint">{kind === "service" ? "Service account" : "No user name"}</span>
          )}
          {active ? null : <span className="ml-2 text-warn md:hidden">suspended</span>}
        </span>
      ),
    },
    {
      head: "Role",
      width: "md:w-40",
      phone: "side",
      cell: (member) =>
        member.source === "github" ? (
          <span className="text-muted-foreground">{roleName(member.role)}</span>
        ) : (
          <MenuButton
            id={`role-${member.user}`}
            align="start"
            menuLabel={`Role of ${memberName(member)}`}
            items={() => [{ choice: "Role", value: member.role, closes: true, onChange: (value) => choose(member, value as Role), options: ROLES.filter(({ value }) => member.kind === "person" || value !== "admin").map(({ value, label, hint }) => ({ value, label, about: hint })) }]}
            className={buttonVariants({ variant: "ghost", size: "sm", className: "-my-1 -ml-2.5 align-middle font-normal! text-foreground! max-md:-my-2.5 max-md:-mr-2.5 max-md:ml-0 max-md:pointer-coarse:-mr-3" })}
            aria-label={`${roleName(member.role)}, role of ${memberName(member)}`}
            aria-disabled={busy === member.user || undefined}
          >
            {roleName(member.role)}
            <ChevronDownIcon className="size-3.5 text-faint" />
          </MenuButton>
        ),
    },
    {
      head: "Last here",
      width: synced ? "md:w-32" : undefined,
      priority: 2,
      cell: ({ kind, last_here }) => (kind === "service" ? null : last_here ? <span title="The last day they opened Sentinel"><span className="md:hidden">here </span>{day(last_here)}</span> : <span className="text-faint">Never<span className="md:hidden"> here</span></span>),
    },
    {
      head: "Second factor",
      width: "md:w-32",
      priority: 3,
      // Who may give away everything here is worth a warning; for the others it is a fact.
      cell: ({ second_factor, role }) => (second_factor === null ? null : <span className={!second_factor && role === "admin" ? "text-warn" : second_factor ? "" : "text-faint"}>{second_factor ? <><span className="max-md:hidden">On</span><span className="md:hidden">second factor</span></> : <><span className="max-md:hidden">Off</span><span className="md:hidden">no second factor</span></>}</span>),
    },
    // A column that says the same in every row says nothing.
    ...(synced
      ? [
          {
            head: "Comes from",
            priority: 3,
            cell: ({ source, synced_ms }: Member) =>
              source === "app" ? (
                "Added here"
              ) : synced_ms ? (
                <>
                  GitHub, confirmed <Ago ms={synced_ms} />
                </>
              ) : (
                "GitHub, not confirmed yet"
              ),
          } satisfies Column<Member>,
        ]
      : []),
    {
      head: "Actions",
      silent: true,
      width: "w-14",
      align: "end",
      phone: "menu",
      cell: (member) => (
        <MenuButton items={() => moreAbout(member)} aria-label={`More about ${memberName(member)}`} className={buttonVariants({ variant: "ghost", size: "icon-sm", className: "-my-1 -mr-1.5 align-middle" })}>
          <EllipsisIcon />
        </MenuButton>
      ),
    },
  ];

  const matching = members
    .filter((member) => !wanted || memberName(member).toLowerCase().includes(wanted) || member.username?.toLowerCase().includes(wanted))
    .sort((a, b) => RANK[a.role] - RANK[b.role] || memberName(a).localeCompare(memberName(b), "en", { numeric: true }));
  const rows = matching.slice(0, drawn);
  const groups = ROLES.toReversed().map(({ value, many, may }) => ({
    key: value,
    head: many,
    note: may,
    count: matching.filter(({ role }) => role === value).length,
    rows: rows.filter(({ role }) => role === value),
  }));

  return (
    <>
      {members.length >= FILTERED_FROM ? (
        <div className="border-t px-(--gutter) py-3">
          <InputGroup className="sm:max-w-72">
            <SearchIcon className="size-4 shrink-0" />
            <InputGroupInput type="search" aria-label="Find a member" placeholder="Name or sign-in" value={text} onChange={(event) => setText(event.currentTarget.value)} autoComplete="off" spellCheck={false} />
          </InputGroup>
        </div>
      ) : null}
      {rows.length ? (
        <DataTable label={`Members of ${slug}`} columns={columns} groups={groups.filter((group) => group.rows.length)} rowKey={({ user }) => user} mark={({ kind }) => (kind === "service" ? <SquareTerminalIcon className="text-faint" /> : <UserIcon className="text-faint" />)} />
      ) : (
        <Empty
          title="Nobody matches"
          className="border-t"
          action={
            <Button size="sm" onClick={() => setText("")}>
              Show all members
            </Button>
          }
        >
          No member has “{text.trim()}” in their name or sign-in.
        </Empty>
      )}
      {matching.length > rows.length ? (
        <div className="flex items-center gap-3 px-(--gutter) py-3 text-muted-foreground">
          <Button size="sm" onClick={() => setDrawn(drawn + PAGE)}>
            Show more
          </Button>
          {rows.length} of {matching.length}
        </div>
      ) : null}
      <Suspense fallback={null}>
        {asking ? (
          asking.role ? (
            <Confirm
              title={`Give up administering ${slug}?`}
              action="Give it up"
              keep="Stay administrator"
              onConfirm={async () => {
                const result = await send("demote", ...setRole(asking.member, asking.role!));
                return result.ok ? null : why(result.error);
              }}
              onClose={() => setAsking(null)}
              question={<ReasonQuestion />}
            >
              <p>You become {NOW[asking.role]} and can no longer manage people, secrets and storage of {slug}. Only another administrator can undo this.</p>
            </Confirm>
          ) : (
            <Removal slug={slug} member={asking.member} own={asking.member.user === me} onClose={() => setAsking(null)} send={send} />
          )
        ) : null}
        {giving ? <GiveRepositories slug={slug} user={giving.user} name={memberName(giving)} role={giving.role} onClose={() => setGiving(null)} /> : null}
      </Suspense>
    </>
  );

  function moreAbout(member: Member): MenuEntry[] {
    const own = member.user === me;
    return [
      ...(member.kind === "service" ? [{ label: "Access and grants", icon: <KeyRoundIcon className="size-4 text-muted-foreground" />, href: serviceAccountHref(slug, member.user) } as const] : []),
      ...(member.kind === "service" ? [] : [{ label: member.user === me ? "What you can see" : "See as this person", icon: <EyeIcon className="size-4 text-muted-foreground" />, href: memberHref(slug, member.user) } as const]),
      // An administrator has them all, and a service account a page of its own.
      ...(member.role === "admin" || !member.active || member.kind === "service" ? [] : [{ label: "Repositories they see", icon: <FolderGit2Icon className="size-4 text-muted-foreground" />, onSelect: () => setGiving(member) }]),
      {
        label: "Copy user ID",
        icon: <CopyIcon className="size-4 text-muted-foreground" />,
        onSelect: () =>
          void navigator.clipboard.writeText(member.user).then(
            () => toast("done", `The user ID of ${memberName(member)} is copied.`),
            () => toast("failed", "The browser did not allow copying."),
          ),
      },
      ...(member.source === "github"
        ? []
        : (["separator", { danger: true, label: own ? `Leave ${slug}` : `Remove from ${slug}`, icon: own ? <LogOutIcon className="size-4" /> : <Trash2Icon className="size-4" />, onSelect: () => setAsking({ member, role: null }) }] as const)),
    ];
  }
}

function Removal({ slug, member, own, onClose, send }: { slug: string; member: Member; own: boolean; onClose: () => void; send: ReturnType<typeof useAccessChange>["send"] }) {
  const name = memberName(member);
  return (
    <Confirm
      title={own ? `Leave ${slug}?` : `Remove ${name} from ${slug}?`}
      action={own ? "Leave" : "Remove"}
      keep="Cancel"
      onConfirm={async () => {
        const result = await send("remove", memberPath(slug, member.user), { method: "DELETE" }, own ? `You have left ${slug}.` : `${name} is no longer a member.`);
        return result.ok ? null : why(result.error);
      }}
      onClose={onClose}
      question={<ReasonQuestion />}
      leaves
    >
      <p>
        {own ? "You lose" : `${name} loses`} access to every repository of {slug} at once. Every token issued for {own ? "you" : "this account"} here stops working.
      </p>
      <p>Runs that were started and changes that were made stay.</p>
    </Confirm>
  );
}
