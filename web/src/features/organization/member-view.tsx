"use client";
import { useDeferredValue, useState } from "react";
import type { MemberAccess, Role } from "@/api/administration";
import { type Column, DataTable } from "@/components/table/data-table";
import { Button } from "@/components/ui/button";
import { Empty } from "@/components/ui/empty";
import { FolderGit2Icon, SearchIcon } from "@/components/ui/icons";
import { InputGroup, InputGroupInput } from "@/components/ui/input-group";
import { Link } from "@/components/ui/link";
import { repositoryHref } from "@/lib/routes";
import { accessWords, roleName } from "./words";

type Seen = MemberAccess["repositories"][number];
const FILTERED_FROM = 12;
/** Rows drawn at once. */
const PAGE = 100;

/** Which grant a right comes from, and what the role takes off it. */
function why({ access, may, source }: Seen, role: Role, slug: string) {
  if (role === "admin") return { from: `Administrator of ${slug}`, less: null };
  return { from: source === "github" ? "Follows GitHub" : "Given here", less: may.length < access.length ? `Given: ${accessWords(access).toLowerCase()}. The role ${roleName(role)} allows less` : null };
}

/** The repositories a member sees, what they may do in each, and why. Nothing here can be changed. */
export function MemberRepositories({ slug, role, repositories, ids }: { slug: string; role: Role; repositories: Seen[]; /** By name, for the links of the administrator who looks at this. */ ids: Record<string, string> }) {
  const [text, setText] = useState("");
  const [drawn, setDrawn] = useState(PAGE);
  const wanted = useDeferredValue(text.trim().toLowerCase());
  const matching = repositories.filter(({ name }) => name.toLowerCase().includes(wanted));
  const rows = matching.slice(0, drawn);
  const columns: Column<Seen>[] = [
    {
      head: "Repository",
      width: "md:w-[38%]",
      cell: ({ name }) =>
        ids[name] ? (
          <Link href={repositoryHref(ids[name])} title={name} className="-my-1 block truncate py-1 decoration-line-strong hover:underline">
            {name}
          </Link>
        ) : (
          <span title={name} className="block truncate">
            {name}
          </span>
        ),
    },
    { head: "May", width: "md:w-[28%]", cell: ({ may }) => <span className="text-foreground">{accessWords(may)}</span> },
    {
      head: "Because",
      flows: true,
      cell: (each) => {
        const { from, less } = why(each, role, slug);
        return (
          <>
            {from}
            {less ? <span className="block text-xs text-warn max-md:inline max-md:before:content-['._']">{less}</span> : null}
          </>
        );
      },
    },
  ];
  return (
    <>
      {repositories.length >= FILTERED_FROM ? (
        <div className="px-(--gutter) pb-3">
          <InputGroup className="sm:max-w-72">
            <SearchIcon className="size-4 shrink-0" />
            <InputGroupInput type="search" aria-label="Find a repository" placeholder="Find a repository" value={text} onChange={(event) => setText(event.currentTarget.value)} autoComplete="off" spellCheck={false} />
          </InputGroup>
        </div>
      ) : null}
      {rows.length ? (
        <div className="-mb-px">
          <DataTable label="Repositories they see" columns={columns} groups={[{ key: "all", rows }]} rowKey={({ name }) => name} mark={() => <FolderGit2Icon className="text-faint" />} />
        </div>
      ) : (
        <Empty title="No repository matches" className="border-t">
          They see no repository with “{text.trim()}” in its name.
        </Empty>
      )}
      {matching.length > rows.length ? (
        <div className="flex items-center gap-3 border-t px-(--gutter) py-3 text-muted-foreground">
          <Button size="sm" onClick={() => setDrawn(drawn + PAGE)}>
            Show more
          </Button>
          {rows.length} of {matching.length}
        </div>
      ) : null}
    </>
  );
}
