import type { Metadata } from "next";
import { Suspense } from "react";
import type { Members } from "@/api/administration";
import type { RepositoriesSummary, Tenant } from "@/api/types";
import { PageHead } from "@/components/page/page-head";
import { TopBar } from "@/components/shell/top-bar";
import { type Column, DataTable } from "@/components/table/data-table";
import { RowLink } from "@/components/table/opens";
import { Empty } from "@/components/ui/empty";
import { CreateOrganization } from "@/features/organization/create";
import { roleName } from "@/features/organization/words";
import { count } from "@/lib/format";
import { organizationHref } from "@/lib/places";
import { read, session } from "@/server/controller";
import { tenantPath } from "@/server/organizations";

export const metadata: Metadata = { title: "Organizations" };

/** Of so many the people and repositories are counted: each is two reads of its own. */
const COUNTED = 20;

export default async function OrganizationsPage() {
  const current = await session();
  if (!current.ok) return null; // The frame says why.
  const { tenants } = current.value;
  const counted = new Set(tenants.slice(0, COUNTED).map(({ slug }) => slug));
  const shared = tenants.filter(({ kind }) => kind !== "personal").length;
  const columns: Column<Tenant>[] = [
    {
      head: "Name",
      width: "md:w-[32%]",
      cell: ({ slug, kind }) => (
        <span className="flex min-w-0 gap-2">
          <RowLink href={organizationHref(slug)} title={slug} className="-my-1 truncate py-1">
            {slug}
          </RowLink>
          {kind === "personal" ? <span className="shrink-0 font-normal text-faint">your own space</span> : null}
        </span>
      ),
    },
    { head: "Your role", width: "md:w-[18%]", phone: "side", cell: ({ role }) => <span className="text-muted-foreground">{roleName(role)}</span> },
    {
      head: "People",
      width: "md:w-[16%]",
      cell: ({ slug, kind, role }) => (kind !== "personal" && role === "admin" && counted.has(slug) ? <Suspense fallback={null}><People slug={slug} /></Suspense> : null),
    },
    { head: "Repositories", width: "md:w-[18%]", cell: ({ slug }) => (counted.has(slug) ? <Suspense fallback={null}><Repositories slug={slug} /></Suspense> : null) },
    { head: "Members come from", priority: 2, phone: "off", cell: ({ kind, membership }) => (kind === "personal" ? null : membership === "github" ? "GitHub" : "Sentinel") },
  ];
  return (
    <>
      <TopBar page="Organizations">
        <CreateOrganization size="sm" />
      </TopBar>
      <PageHead title="Organizations" facts={tenants.length ? (shared ? `You belong to ${count(shared, "organization")}.` : "Only your own space so far.") : null} />
      {tenants.length ? (
        <DataTable label="Your organizations" columns={columns} groups={[{ key: "all", rows: tenants }]} rowKey={({ slug }) => slug} opens={({ slug }) => organizationHref(slug)} />
      ) : (
        <Empty title="You are not in an organization yet" className="border-t" action={<CreateOrganization />}>
          Open the link in an invitation, ask an administrator to add you, or create one.
        </Empty>
      )}
      <p className="max-w-[72ch] px-(--gutter) py-4 text-xs text-muted-foreground">One that takes its members from GitHub appears once GitHub confirms that you belong to it. Sentinel asks at every sign-in.</p>
    </>
  );
}

async function People({ slug }: { slug: string }) {
  const found = await read<Members>(`${tenantPath(slug)}/members?limit=100`);
  if (!found.ok) return null;
  const people = found.value.members.filter(({ kind }) => kind === "person").length;
  return found.value.next ? "More than 100" : <Counted n={people} one="person" many="people" />;
}

async function Repositories({ slug }: { slug: string }) {
  const found = await read<RepositoriesSummary>(`/api/v1/repositories/summary?limit=1&tenant=${encodeURIComponent(slug)}`);
  return found.ok ? <Counted n={found.value.total} one="repository" many="repositories" /> : null;
}

/** What is counted stands in the head of the column, which a phone does not show. */
const Counted = ({ n, one, many }: { n: number; one: string; many: string }) => (
  <>
    {n.toLocaleString("en")}
    <span className="md:sr-only"> {n === 1 ? one : many}</span>
  </>
);
