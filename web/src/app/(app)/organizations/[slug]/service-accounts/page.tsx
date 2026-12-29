import type { Metadata } from "next";
import type { Grants } from "@/api/types";
import { Load } from "@/components/page/load";
import { TableSkeleton } from "@/components/table/skeleton";
import { Empty } from "@/components/ui/empty";
import { OrganizationPage } from "@/features/organization/page";
import { ReasonField } from "@/features/organization/reason";
import { AskService, ServiceAccountTable } from "@/features/organization/service-accounts";
import { servicePath } from "@/features/organization/service-words";
import { read, required } from "@/server/controller";
import { membersOf, standing } from "@/server/organizations";

export const metadata: Metadata = { title: "Service accounts" };

/** Of so many accounts the tokens are read: each account is a read of its own. */
const ASKED = 30;

export default async function ServiceAccountsPage({ params }: PageProps<"/organizations/[slug]/service-accounts">) {
  const { slug } = await params;
  const { admin } = await standing(slug);
  return (
    <OrganizationPage
      slug={slug}
      section="service-accounts"
      title="Service accounts"
      facts="For machines and agents, so that nobody has to share an account of their own."
      actions={admin ? <AskService of="create" slug={slug} label="Create account" primary size="sm" /> : null}
      skeleton={<TableSkeleton label="Reading the service accounts" rows={4} columns={5} />}
    >
      {async () => (
        <>
          <ReasonField />
          {await List({ slug })}
        </>
      )}
    </OrganizationPage>
  );
}

async function List({ slug }: { slug: string }) {
  const at = Date.now();
  const members = await required(await membersOf(slug));
  const accounts = members.ok ? members.value.members.filter(({ kind }) => kind === "service") : [];
  const grants = await Promise.all(accounts.slice(0, ASKED).map(({ user }) => read<Grants>(servicePath(slug, user, "grants"))));
  return (
    <Load of={members} what="the service accounts" needs={`It takes the role administrator in ${slug}.`}>
      {({ complete }) => (
        <>
          {accounts.length ? (
            <ServiceAccountTable
              slug={slug}
              at={at}
              accounts={accounts.map((member, i) => {
                const found = grants[i];
                return { member, grants: found?.ok ? found.value.grants : undefined };
              })}
            />
          ) : (
            <Empty title="No service account yet" className="border-t" action={<AskService of="create" slug={slug} label="Create a service account" primary />}>
              A deploy script, a bot or an agent gets one here: its own repositories, its own tokens, and its own name in the activity.
            </Empty>
          )}
          {complete ? null : <p className="px-(--gutter) py-3 text-muted-foreground">Only those among the first 1,000 members are shown.</p>}
        </>
      )}
    </Load>
  );
}
