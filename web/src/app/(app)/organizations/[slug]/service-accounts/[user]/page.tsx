import type { Metadata } from "next";
import { notFound } from "next/navigation";
import type { MemberAccess } from "@/api/administration";
import type { Grants } from "@/api/types";
import { WithRail } from "@/components/page/layouts";
import { Problem } from "@/components/page/load";
import { PageHead } from "@/components/page/page-head";
import { Fact, Facts, Section } from "@/components/page/section";
import { TopBar } from "@/components/shell/top-bar";
import { Link } from "@/components/ui/link";
import { ReasonField } from "@/features/organization/reason";
import { AskService, ServiceRepositoryTable, Tokens } from "@/features/organization/service-accounts";
import { SERVICE_ROLES, servicePath } from "@/features/organization/service-words";
import { memberName, memberPath, roleName } from "@/features/organization/words";
import { organizationHref } from "@/lib/places";
import { read, required } from "@/server/controller";
import { readAll } from "@/server/pages";
import { membersOf, repositoriesOf } from "@/server/organizations";

export const metadata: Metadata = { title: "Service account" };

export default async function ServiceAccountPage({ params }: PageProps<"/organizations/[slug]/service-accounts/[user]">) {
  const { slug, user } = await params;
  if (!/^usr_[0-9a-f-]{1,40}$/.test(user)) notFound();
  const at = Date.now();
  const [grants, repos, members, { repositories }] = await Promise.all([
    read<Grants>(servicePath(slug, user, "grants")).then(required),
    readAll(`${memberPath(slug, user)}/access`, ({ repositories }: MemberAccess) => repositories.filter(({ access }) => access.length)),
    membersOf(slug),
    repositoriesOf(slug),
  ]);
  const member = members.ok ? members.value.members.find((each) => each.user === user) : undefined;
  const name = member ? memberName(member) : "Service account";
  const about = { slug, user, account: name, role: member?.role ?? "operator", repositories: repositories.map((each) => each.name) };
  const given = repos.ok ? repos.value : null;
  // A controller without this read answers 404; anything else is a failure.
  const silent = !repos.ok && repos.error.status === 404;
  const setRepository = (primary: boolean) => <AskService of="access" {...about} given={given} label="Set a repository" size="sm" primary={primary} />;
  return (
    <>
      <TopBar
        trail={[
          { label: slug, href: organizationHref(slug) },
          { label: "Service accounts", href: organizationHref(slug, "service-accounts") },
        ]}
        page={name}
      >
        {grants.ok ? <AskService of="token" {...about} label="Issue a token" size="sm" primary /> : null}
      </TopBar>
      <PageHead title={name} facts={member ? `${member.active ? "" : "Suspended: none of its tokens works. "}${roleName(member.role)}. ${SERVICE_ROLES.find(({ value }) => value === member.role)?.hint ?? ""}` : null} />
      <ReasonField />
      <WithRail
        rail={
          <>
            <Section title="Account">
              <Facts>
                <Fact label="Role">{member ? roleName(member.role) : "Could not be read"}</Fact>
                <Fact label="ID" mono>
                  <span className="break-all">{user}</span>
                </Fact>
              </Facts>
              <p className="px-(--gutter) pb-4 text-muted-foreground">
                Its role is changed, and it is removed, under{" "}
                <Link href={organizationHref(slug, "members", { q: name })} className="underline decoration-line-strong hover:text-foreground">
                  Members
                </Link>
                .
              </p>
            </Section>
            <Section title="On the machine">
              <div className="flex flex-col gap-3 px-(--gutter) pb-4 text-muted-foreground">
                <p>With a new token comes the command that signs the machine in. It renews its access by itself until the token ends.</p>
                <p>What it does stands in the activity under the name {name}.</p>
              </div>
            </Section>
          </>
        }
      >
        <Section title="Tokens">
          {!grants.ok ? (
            <div className="px-(--gutter) pb-5">
              <Problem inside fault={grants.error} what="its tokens" needs={`It takes the role administrator in ${slug}.`} />
            </div>
          ) : grants.value.grants.length ? (
            <div className="-mb-px">
              <Tokens account={name} grants={grants.value.grants} repositories={Object.fromEntries(repositories.map((each) => [each.id, each.name]))} at={at} />
            </div>
          ) : (
            <p className="px-(--gutter) pb-5 text-muted-foreground">None yet, so nothing can sign in as {name}.</p>
          )}
        </Section>
        <Section title="Repositories" aside={given?.length || silent ? setRepository(false) : null}>
          {given ? (
            given.length ? (
              <ServiceRepositoryTable slug={slug} account={name} repos={given} />
            ) : (
              <div className="flex flex-col items-start gap-3 px-(--gutter) pb-5">
                <p className="text-muted-foreground">None yet, so its tokens reach nothing.</p>
                {setRepository(false)}
              </div>
            )
          ) : silent ? (
            <p className="max-w-[72ch] px-(--gutter) pb-5 text-muted-foreground">It reaches only the repositories it was given. Sentinel cannot show yet which those are, but it can set them.</p>
          ) : repos.ok ? null : (
            <div className="px-(--gutter) pb-5">
              <Problem inside fault={repos.error} what="its repositories" />
            </div>
          )}
        </Section>
      </WithRail>
    </>
  );
}
