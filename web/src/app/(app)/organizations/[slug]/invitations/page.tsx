import type { Metadata } from "next";
import { Load } from "@/components/page/load";
import { TableSkeleton } from "@/components/table/skeleton";
import { Empty } from "@/components/ui/empty";
import { AddPeople } from "@/features/organization/add-button";
import { InvitationTable } from "@/features/organization/invitations";
import { invitationsOf, OrganizationPage, uninvited } from "@/features/organization/page";
import { ReasonField } from "@/features/organization/reason";
import { now } from "@/lib/now";
import { required } from "@/server/controller";
import { standing } from "@/server/organizations";

export const metadata: Metadata = { title: "Invitations" };

const WITHOUT = {
  personal: "A personal space has no other members. To work with others, ask a platform administrator for an organization.",
  github: "GitHub decides who is a member. Invite the person to the organization there.",
  installed: "GitHub is connected, so nobody is invited by email. The person signs in once, then gives you their user ID for Add people.",
};

export default async function InvitationsPage({ params }: PageProps<"/organizations/[slug]/invitations">) {
  const { slug } = await params;
  const [off, { admin }] = await Promise.all([uninvited(slug), standing(slug)]);
  return (
    <OrganizationPage
      slug={slug}
      section="invitations"
      title="Invitations"
      facts={off ? null : "Each works once, and only for the account that confirms its address."}
      actions={admin && off !== "personal" && off !== "github" ? <AddPeople slug={slug} invites={!off} /> : null}
      skeleton={<TableSkeleton label="Reading the invitations" rows={4} columns={3} />}
    >
      {async () =>
        off ? (
          <Empty title="There are no invitations here" className="border-t">
            {WITHOUT[off]}
          </Empty>
        ) : (
          <>
            <ReasonField />
            {await InvitationList({ slug })}
          </>
        )
      }
    </OrganizationPage>
  );
}

async function InvitationList({ slug }: { slug: string }) {
  const invitations = await invitationsOf(slug).then(required);
  return (
    <Load of={invitations} what={`the invitations of ${slug}`} needs={`It takes the role administrator in ${slug}.`}>
      {({ invitations: list }) =>
        list.length ? (
          <InvitationTable slug={slug} invitations={list} now={now()} />
        ) : (
          <Empty title="Nobody has been invited" className="border-t">
            Add people with their email address, and their invitation stands here until they accept it.
          </Empty>
        )
      }
    </Load>
  );
}
