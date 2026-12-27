import type { Metadata } from "next";
import type { Invitations } from "@/api/administration";
import { InvitationTable, Invite } from "@/features/organization/invitations";
import { ReasonField } from "@/features/organization/reason";
import { read, required } from "@/server/controller";
import { organization, tenantPath } from "@/server/organizations";
import { Load } from "@/ui/load";
import { Nothing, Part } from "@/ui/page";

export const metadata: Metadata = { title: "Invitations" };

export default async function InvitationsPage({ params }: PageProps<"/organizations/[slug]/invitations">) {
  const { slug } = await params;
  const found = await organization(slug);
  if (!found.ok) return null; // The frame says why.
  const { kind, membership, github_installation } = found.value;
  if (kind === "personal" || membership === "github" || github_installation) {
    return (
      <Part title="Invitations">
        <Nothing>
          {kind === "personal"
            ? "A personal space has no other members. To work with others, create an organization."
            : membership === "github"
              ? "The members come from GitHub, so nobody is invited here. Add the person to the organization on GitHub."
              : "The GitHub App is installed for this organization, so there are no invitations by email. Add people who have an account under Members."}
        </Nothing>
      </Part>
    );
  }
  const invitations = await required(await read<Invitations>(`${tenantPath(slug)}/invitations`));
  return (
    <>
      <ReasonField />
      <Part title="Invite somebody" lead="The invitation works once, and only for the account that confirms this address.">
        <Invite slug={slug} />
      </Part>
      <Part title="Invitations">
        <Load of={invitations} what={`the invitations of ${slug}`}>
          {({ invitations: list }) => (list.length ? <InvitationTable slug={slug} invitations={list} /> : <Nothing>Nobody has been invited yet.</Nothing>)}
        </Load>
      </Part>
    </>
  );
}
