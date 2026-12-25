import type { Metadata } from "next";
import { notFound } from "next/navigation";
import type { Grants } from "@/api/administration";
import { ReasonField } from "@/features/organization/reason";
import { IssueToken, Tokens } from "@/features/organization/service-accounts";
import { roleName } from "@/features/organization/words";
import { repositoryHref, organizationHref } from "@/lib/places";
import { read, required } from "@/server/controller";
import { membersOf, repositoriesOf, tenantPath } from "@/server/organizations";
import { Link } from "@/ui/link";
import { Load } from "@/ui/load";
import { Fact, Facts, Nothing, Part } from "@/ui/page";

export const metadata: Metadata = { title: "Service account" };

export default async function ServiceAccountPage({ params }: PageProps<"/organizations/[slug]/service-accounts/[user]">) {
  const { slug, user } = await params;
  if (!/^usr_[0-9a-f-]{1,40}$/.test(user)) notFound();
  const [grants, members, { repositories }] = await Promise.all([
    read<Grants>(`${tenantPath(slug)}/service-accounts/${user}/grants`).then(required),
    membersOf(slug),
    repositoriesOf(slug),
  ]);
  const account = members.ok ? members.value.members.find((each) => each.user === user) : undefined;
  const name = account?.display_name ?? "This service account";
  const names = Object.fromEntries(repositories.map((repo) => [repo.id, repo.name]));
  return (
    <>
      <ReasonField />
      <Part
        title={name}
        action={
          <Link href={organizationHref(slug, "service-accounts")} className="underline">
            All service accounts
          </Link>
        }
      >
        <Facts>
          <Fact label="Role">{account ? roleName(account.role) : "Could not be read"}</Fact>
          <Fact label="Account">
            <code className="font-mono text-small break-all">{user}</code>
          </Fact>
        </Facts>
      </Part>
      <Part title="Repositories" lead="It may use only the ones it is given. Open a repository to give it access there.">
        {repositories.length ? (
          <ul className="flex flex-wrap gap-x-5 gap-y-1">
            {repositories.slice(0, 50).map(({ id, name }) => (
              <li key={id}>
                <Link href={repositoryHref(slug, name)} className="break-all underline">
                  {name}
                </Link>
              </li>
            ))}
            {repositories.length > 50 ? (
              <li>
                <Link href={organizationHref(slug, "repositories")} className="underline">
                  and {repositories.length - 50} more
                </Link>
              </li>
            ) : null}
          </ul>
        ) : (
          <Nothing>There is no repository yet.</Nothing>
        )}
      </Part>
      <Part title="Tokens">
        <Load of={grants} what="its tokens">
          {({ grants: list }) => (list.length ? <Tokens account={name} grants={list} repositories={names} /> : <Nothing>None was issued yet.</Nothing>)}
        </Load>
      </Part>
      <Part title="Issue a token" lead="The machine imports it once with the command line, and renews its access by itself until the token ends.">
        <IssueToken slug={slug} user={user} account={name} repositories={repositories.map(({ name }) => name)} />
      </Part>
    </>
  );
}
