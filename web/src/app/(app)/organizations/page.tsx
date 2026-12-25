import type { Metadata } from "next";
import { CreateOrganization } from "@/features/organization/create";
import { roleName } from "@/features/organization/words";
import { organizationHref } from "@/lib/places";
import { session } from "@/server/controller";
import { Link } from "@/ui/link";
import { Nothing, Page, Part } from "@/ui/page";
import { Cell, Name, Row, Table } from "@/ui/table";

export const metadata: Metadata = { title: "Organizations" };

export default async function OrganizationsPage() {
  const current = await session();
  if (!current.ok) return null; // The frame says why.
  const { tenants } = current.value;
  return (
    <Page title="Organizations">
      <div className="mt-4">
        {tenants.length ? (
          <Table caption="Your organizations" columns={["Name", "Your role", "Members come from"]}>
            {tenants.map(({ slug, role, kind, membership }) => (
              <Row key={slug}>
                <Name>
                  <Link href={organizationHref(slug)} className="underline">
                    {slug}
                  </Link>
                </Name>
                <Cell label="Your role">{roleName(role)}</Cell>
                <Cell label="Members">{kind === "personal" ? "Only you: this is your own space" : membership === "github" ? "GitHub" : "Sentinel"}</Cell>
              </Row>
            ))}
          </Table>
        ) : (
          <Nothing>You are not in an organization yet. Open the link in an invitation, ask an administrator to add you, or create an organization.</Nothing>
        )}
        <p className="mt-4 max-w-prose text-quiet">An organization that takes its members from GitHub appears here once GitHub confirms that you belong to it. Sentinel asks at every sign-in.</p>
      </div>
      <Part title="Create an organization" lead="You become its administrator. Whether you may create one is decided by the platform's administrators.">
        <CreateOrganization />
      </Part>
    </Page>
  );
}
