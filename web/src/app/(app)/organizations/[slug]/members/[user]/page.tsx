import type { Metadata } from "next";
import { notFound } from "next/navigation";
import type { MemberAccess } from "@/api/administration";
import { WithRail } from "@/components/page/layouts";
import { Problem } from "@/components/page/load";
import { PageHead } from "@/components/page/page-head";
import { Fact, Facts, Section } from "@/components/page/section";
import { TopBar } from "@/components/shell/top-bar";
import { buttonVariants } from "@/components/ui/button";
import { CheckIcon, EyeIcon } from "@/components/ui/icons";
import { Link } from "@/components/ui/link";
import { MemberRepositories } from "@/features/organization/member-view";
import { sectionsFor } from "@/features/organization/page";
import { memberName, memberPath, ROLES, roleName } from "@/features/organization/words";
import { count, day } from "@/lib/format";
import { organizationHref } from "@/lib/places";
import { required, session } from "@/server/controller";
import { membersOf, repositoriesOf, standing } from "@/server/organizations";
import { readAll } from "@/server/pages";

export const metadata: Metadata = { title: "What a member sees" };

/** Says what a member sees, to an administrator. It reads the member's grants and never acts as the member. */
export default async function MemberPage({ params }: PageProps<"/organizations/[slug]/members/[user]">) {
  const { slug, user } = await params;
  if (!/^usr_[0-9a-f-]{1,40}$/.test(user)) notFound();
  const { admin } = await standing(slug);
  const trail = [
    { label: slug, href: organizationHref(slug) },
    { label: "Members", href: organizationHref(slug, "members") },
  ];
  const [access, members, { repositories, complete }, current] = await Promise.all([
    readAll(`${memberPath(slug, user)}/access`, (page: MemberAccess) => [page]).then(required),
    admin ? membersOf(slug) : null,
    repositoriesOf(slug),
    session(),
  ]);
  if (!access.ok) {
    if (access.error.status === 404) notFound();
    return (
      <>
        <TopBar trail={trail} page="A member" />
        <PageHead title="What a member sees" />
        <Problem fault={access.error} what="what this member sees" needs={`It takes the role administrator in ${slug}.`} />
      </>
    );
  }
  const own = current.ok && current.value.me.user === user;
  const member = members?.ok ? members.value.members.find((each) => each.user === user) : undefined;
  const role = access.value[0]?.role ?? "reader";
  const seen = access.value.flatMap((page) => page.repositories).filter(({ may }) => may.length);
  const name = own ? "you" : member ? memberName(member) : "this member";
  const [They, sees] = own ? ["You", "see"] : [member ? memberName(member) : "This member", "sees"];
  const suspended = member?.active === false;
  const hidden = repositories.length - seen.length;
  const able = (what: "run" | "publish" | "secrets") => seen.filter(({ may }) => may.includes(what)).length;
  const may = [
    { what: "Start, cancel and repeat runs", of: able("run") },
    { what: "Publish", of: able("publish") },
    { what: "Set secrets", of: able("secrets") },
  ];
  return (
    <>
      <TopBar trail={trail} page={own ? "You" : (member ? memberName(member) : "Member")} />
      <PageHead title={own ? `What you see of ${slug}` : `${slug}, as ${name} sees it`} facts={suspended ? "The account is suspended: nobody can sign in with it." : seen.length === 0 && hidden > 0 && admin ? `${They} ${sees} none of the ${hidden}${complete ? "" : " or more"} ${hidden === 1 ? "repository" : "repositories"}, not even their names.` : `${They} ${sees} ${seen.length === 0 ? "no repository" : `${hidden === 0 ? "all " : ""}${count(seen.length, "repository", "repositories")}`}${hidden > 0 && admin ? `. The other ${hidden}${complete ? "" : " or more"} ${hidden === 1 ? "is" : "are"} not even listed for ${own ? "you" : "them"}` : ""}.`} />
      <WithRail
        rail={
          <>
            <Section title="Account">
              <Facts>
                <Fact label="Role">{roleName(role)}</Fact>
                {member ? (
                  <>
                    <Fact label="Comes from">{member.source === "github" ? "GitHub" : "Added here"}</Fact>
                    <Fact label="Last here">{member.last_here ? day(member.last_here) : "Never"}</Fact>
                  </>
                ) : null}
              </Facts>
              <p className="px-(--gutter) pb-4 text-muted-foreground">{ROLES.find(({ value }) => value === role)?.hint}</p>
            </Section>
            <Section title={`Pages of ${slug}`}>
              <ul className="flex flex-col gap-1.5 px-(--gutter) pb-4">
                {sectionsFor(role).map(({ label, gets }) => (
                  <li key={label} className={`flex items-center justify-between gap-4 ${gets ? "" : "text-faint"}`}>
                    {label}
                    {gets ? (
                      <>
                        <CheckIcon className="size-4 text-muted-foreground" />
                        <span className="sr-only">shown</span>
                      </>
                    ) : (
                      <span className="text-xs">Not shown</span>
                    )}
                  </li>
                ))}
              </ul>
            </Section>
            {admin ? (
              <Section title="To look, not to act">
                <div className="flex flex-col items-start gap-3 px-(--gutter) pb-4 text-muted-foreground">
                  <p>This page is worked out from what was given. Nobody can act as somebody else here.</p>
                  <Link href={organizationHref(slug, "members", { q: member ? memberName(member) : null })} className={buttonVariants({ size: "sm" })}>
                    Change it under Members
                  </Link>
                </div>
              </Section>
            ) : null}
          </>
        }
      >
        {seen.length ? (
          <>
            <Section title={own ? "What you may do" : "What they may do"}>
              <ul className="grid gap-x-8 gap-y-1.5 px-(--gutter) pb-4 sm:grid-cols-2">
                <Right what="See runs, logs and artifacts" of={seen.length} all={seen.length} />
                {may.map((each) => (
                  <Right key={each.what} {...each} all={seen.length} />
                ))}
              </ul>
            </Section>
            <Section title="Repositories" aside={seen.length}>
              <MemberRepositories slug={slug} role={role} repositories={seen} ids={Object.fromEntries(repositories.map((each) => [each.name, each.id]))} />
            </Section>
          </>
        ) : (
          <div className="flex items-start gap-2.5 px-(--gutter) py-5 text-muted-foreground">
            <EyeIcon className="mt-0.5 size-4 shrink-0" />
            <p>
              {suspended ? "A suspended account gets nothing, whatever it was given." : `${own ? "You find" : "They find"} the pages empty: no run, no log and no worker is shown. ${own ? "An administrator gives access, repository by repository." : "Give them repositories under Members."}`}
            </p>
          </div>
        )}
      </WithRail>
    </>
  );
}

const Right = ({ what, of, all }: { what: string; of: number; all: number }) => (
  <li className="flex items-baseline justify-between gap-4 border-b py-1">
    <span className={of ? "" : "text-faint"}>{what}</span>
    <span className={of ? "text-muted-foreground" : "text-faint"}>{of === 0 ? "Nowhere" : of === all ? (all === 1 ? "There" : `In all ${all}`) : `In ${of} of ${all}`}</span>
  </li>
);
