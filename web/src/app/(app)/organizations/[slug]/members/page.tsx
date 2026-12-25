import type { Metadata } from "next";
import type { Members } from "@/api/administration";
import { AddMember, MemberTable } from "@/features/organization/members";
import { ReasonField } from "@/features/organization/reason";
import { organizationHref } from "@/lib/places";
import { read, required, session } from "@/server/controller";
import { organization, tenantPath } from "@/server/organizations";
import { Link } from "@/ui/link";
import { Load } from "@/ui/load";
import { Part } from "@/ui/page";

export const metadata: Metadata = { title: "Members" };

const USER = /^usr_[0-9a-f-]{1,40}$/;

export default async function MembersPage({ params, searchParams }: PageProps<"/organizations/[slug]/members">) {
  const [{ slug }, { after }] = await Promise.all([params, searchParams]);
  const from = typeof after === "string" && USER.test(after) ? after : null;
  const [members, found, current] = await Promise.all([
    read<Members>(`${tenantPath(slug)}/members?limit=100${from ? `&after=${from}` : ""}`).then(required),
    organization(slug),
    session(),
  ]);
  const it = found.ok ? found.value : null;
  const invites = it?.kind === "organization" && it.membership === "app" && !it.github_installation;
  return (
    <>
      <ReasonField />
      <Part
        title="Members"
        lead={
          it?.membership === "github"
            ? "People come from GitHub, so they are added, changed and removed there. Service accounts are managed here."
            : "Readers and operators see only the repositories they are given. Administrators have all of them."
        }
      >
        <Load of={members} what={`the members of ${slug}`}>
          {({ members: list, next }) => (
            <>
              <MemberTable slug={slug} members={list} me={current.ok ? current.value.me.user : null} />
              {from || next ? (
                <p className="mt-4 flex gap-4">
                  {from ? (
                    <Link href={organizationHref(slug, "members")} className="underline">
                      First members
                    </Link>
                  ) : null}
                  {next ? (
                    <Link href={organizationHref(slug, "members", { after: next })} className="underline">
                      More members
                    </Link>
                  ) : null}
                </p>
              ) : null}
            </>
          )}
        </Load>
      </Part>
      {it?.kind === "organization" && it.membership === "app" ? (
        <Part
          title="Add somebody who has an account"
          lead={
            invites ? (
              <p>
                For somebody without an account,{" "}
                <Link href={organizationHref(slug, "invitations")} className="underline">
                  send an invitation
                </Link>{" "}
                instead.
              </p>
            ) : null
          }
        >
          <AddMember slug={slug} />
        </Part>
      ) : null}
    </>
  );
}
