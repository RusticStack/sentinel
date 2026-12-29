import type { Metadata } from "next";
import type { ReactNode } from "react";
import { Load } from "@/components/page/load";
import { TableSkeleton } from "@/components/table/skeleton";
import { AddPeople } from "@/features/organization/add-button";
import { Joining } from "@/features/organization/joining";
import { MemberTable } from "@/features/organization/members";
import { OrganizationPage } from "@/features/organization/page";
import { ReasonField } from "@/features/organization/reason";
import { count } from "@/lib/format";
import { required, session } from "@/server/controller";
import { membersOf, organization, standing } from "@/server/organizations";

export const metadata: Metadata = { title: "Members" };

export default async function MembersPage({ params, searchParams }: PageProps<"/organizations/[slug]/members">) {
  const [{ slug }, query] = await Promise.all([params, searchParams]);
  const [found, { admin, platform }] = await Promise.all([organization(slug), standing(slug)]);
  const own = found.ok && admin && found.value.kind === "organization" && found.value.membership === "app";
  return (
    <OrganizationPage
      slug={slug}
      section="members"
      title="Members"
      facts={admin ? MemberFacts({ slug }) : null}
      actions={own ? <AddPeople slug={slug} invites={found.ok && !found.value.github_installation} /> : null}
      skeleton={<TableSkeleton label="Reading the members" rows={8} columns={3} />}
    >
      {MemberList({
        slug,
        q: typeof query.q === "string" ? query.q : "",
        joining: admin && found.ok && found.value.kind === "organization" ? <Joining slug={slug} membership={found.value.membership} connected={found.value.github_installation} domains={found.value.auto_join?.applies ? found.value.auto_join.domains : []} platform={platform} /> : null,
      })}
    </OrganizationPage>
  );
}

async function MemberFacts({ slug }: { slug: string }) {
  const members = await membersOf(slug);
  if (!members.ok) return null;
  const people = members.value.members.filter(({ kind }) => kind === "person").length;
  const services = members.value.members.length - people;
  const suspended = members.value.members.filter(({ active }) => !active).length;
  return (
    <>
      {members.value.complete ? "" : "The first "}
      {count(people, "person", "people")}
      {services ? ` and ${count(services, "service account")}` : ""}
      {suspended ? `, ${suspended} suspended` : ""}.
    </>
  );
}

async function MemberList({ slug, q, joining }: { slug: string; q: string; joining: ReactNode }) {
  const [members, current] = await Promise.all([membersOf(slug).then(required), session()]);
  return (
    <>
      <ReasonField />
      {joining}
      <Load of={members} what={`the members of ${slug}`} needs={`It takes the role administrator in ${slug}.`}>
        {(list) => <MemberTable slug={slug} members={list.members} me={current.ok ? current.value.me.user : null} q={q} />}
      </Load>
    </>
  );
}
