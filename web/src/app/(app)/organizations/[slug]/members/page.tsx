import type { Metadata } from "next";
import { Load } from "@/components/page/load";
import { TableSkeleton } from "@/components/table/skeleton";
import { buttonVariants } from "@/components/ui/button";
import { Link } from "@/components/ui/link";
import { AddMember, MemberTable } from "@/features/organization/members";
import { OrganizationPage } from "@/features/organization/page";
import { ReasonField } from "@/features/organization/reason";
import { count } from "@/lib/format";
import { organizationHref } from "@/lib/places";
import { required, session } from "@/server/controller";
import { membersOf, organization, standing } from "@/server/organizations";

export const metadata: Metadata = { title: "Members" };

export default async function MembersPage({ params, searchParams }: PageProps<"/organizations/[slug]/members">) {
  const [{ slug }, query] = await Promise.all([params, searchParams]);
  const [found, { admin }] = await Promise.all([organization(slug), standing(slug)]);
  const own = found.ok && admin && found.value.kind === "organization" && found.value.membership === "app";
  const invites = own && !found.value.github_installation ? organizationHref(slug, "invitations") : null;
  return (
    <OrganizationPage
      slug={slug}
      section="members"
      title="Members"
      facts={admin ? <MemberFacts slug={slug} /> : null}
      actions={
        own ? (
          <>
            {invites ? (
              <Link href={invites} className={buttonVariants({ size: "sm", className: "max-sm:hidden" })}>
                Invite by email
              </Link>
            ) : null}
            <AddMember slug={slug} invites={invites} />
          </>
        ) : null
      }
      skeleton={<TableSkeleton label="Reading the members" rows={8} columns={3} />}
    >
      <ReasonField />
      <MemberList slug={slug} q={typeof query.q === "string" ? query.q : ""} />
    </OrganizationPage>
  );
}

async function MemberFacts({ slug }: { slug: string }) {
  const [members, found] = await Promise.all([membersOf(slug), organization(slug)]);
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
      {found.ok && found.value.membership === "github" ? " GitHub decides who is a member and as what; change it there." : ""}
    </>
  );
}

async function MemberList({ slug, q }: { slug: string; q: string }) {
  const [members, current] = await Promise.all([membersOf(slug).then(required), session()]);
  return (
    <Load of={members} what={`the members of ${slug}`} needs={`It takes the role administrator in ${slug}.`}>
      {(list) => <MemberTable slug={slug} members={list.members} me={current.ok ? current.value.me.user : null} q={q} />}
    </Load>
  );
}
