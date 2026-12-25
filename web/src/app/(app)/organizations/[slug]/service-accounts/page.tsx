import type { Metadata } from "next";
import { ReasonField } from "@/features/organization/reason";
import { CreateServiceAccount } from "@/features/organization/service-accounts";
import { roleName } from "@/features/organization/words";
import { shortId } from "@/lib/format";
import { serviceAccountHref } from "@/lib/places";
import { required } from "@/server/controller";
import { membersOf } from "@/server/organizations";
import { Link } from "@/ui/link";
import { Load } from "@/ui/load";
import { Nothing, Part } from "@/ui/page";
import { Cell, Name, Row, Table } from "@/ui/table";

export const metadata: Metadata = { title: "Service accounts" };

export default async function ServiceAccountsPage({ params }: PageProps<"/organizations/[slug]/service-accounts">) {
  const { slug } = await params;
  const members = await required(await membersOf(slug));
  return (
    <>
      <ReasonField />
      <Part title="Service accounts" lead="For machines and agents that start runs or read results, so that no person's account has to be shared with them.">
        <Load of={members} what="the service accounts">
          {({ members: all, complete }) => {
            const accounts = all.filter(({ kind }) => kind === "service");
            return (
              <>
                {accounts.length ? (
                  <Table caption={`Service accounts of ${slug}`} columns={["Name", "Role", "Account"]}>
                    {accounts.map(({ user, display_name, role, active }) => (
                      <Row key={user}>
                        <Name>
                          <Link href={serviceAccountHref(slug, user)} className="underline">
                            {display_name}
                          </Link>
                          {active ? null : <span className="font-normal text-warn"> (suspended)</span>}
                        </Name>
                        <Cell label="Role">{roleName(role)}</Cell>
                        <Cell label="Account">
                          <code className="font-mono text-small">{shortId(user)}</code>
                        </Cell>
                      </Row>
                    ))}
                  </Table>
                ) : (
                  <Nothing>There is none yet. Create one, give it access to a repository, then issue a token for it.</Nothing>
                )}
                {complete ? null : <p className="mt-3 text-quiet">Only the ones among the first 1,000 members are shown.</p>}
              </>
            );
          }}
        </Load>
      </Part>
      <Part title="Create a service account">
        <CreateServiceAccount slug={slug} />
      </Part>
    </>
  );
}
