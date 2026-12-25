import type { Metadata } from "next";
import { CreateRepository } from "@/features/organization/repositories";
import { count } from "@/lib/format";
import { durationsHref, repositoryHref } from "@/lib/places";
import { feedHref } from "@/lib/routes";
import { repositoriesOf, standing } from "@/server/organizations";
import { Link } from "@/ui/link";
import { Problem } from "@/ui/load";
import { Nothing, Part } from "@/ui/page";
import { Actions, Name, Row, Table } from "@/ui/table";

export const metadata: Metadata = { title: "Repositories" };

export default async function RepositoriesPage({ params }: PageProps<"/organizations/[slug]/repositories">) {
  const { slug } = await params;
  const [{ repositories, fault, complete }, { admin }] = await Promise.all([repositoriesOf(slug), standing(slug)]);
  return (
    <>
      <Part title="Repositories" lead={admin ? null : "The ones you were given. An administrator can give you more."}>
        {fault ? <Problem fault={fault} what={repositories.length ? "the rest of the repositories" : "the repositories"} /> : null}
        {repositories.length ? (
          <Table caption={`Repositories of ${slug}`} columns={["Repository", { label: "Links", silent: true }]} tight>
            {repositories.map(({ id, name }) => (
              <Row key={id}>
                <Name>
                  <Link href={repositoryHref(slug, name)} className="break-all underline">
                    {name}
                  </Link>
                </Name>
                <Actions>
                  <Link href={feedHref({ repo: `${slug}/${name}` })} className="underline">
                    Runs<span className="sr-only"> of {name}</span>
                  </Link>
                  <Link href={durationsHref({ repo: `${slug}/${name}` })} className="ml-3 underline">
                    History<span className="sr-only"> of {name}</span>
                  </Link>
                </Actions>
              </Row>
            ))}
          </Table>
        ) : fault ? null : (
          <Nothing>{admin ? "There is no repository yet." : "You were given no repository yet."}</Nothing>
        )}
        {!fault && !complete ? <p className="mt-3 text-quiet">Only the first {count(repositories.length, "repository", "repositories")} are shown.</p> : null}
      </Part>
      {admin ? (
        <Part
          title="Add a repository"
          lead="Repositories of a GitHub App installation add themselves. For any other Git server, create the name here, then connect it on the controller's machine, where its credentials stay."
        >
          <CreateRepository slug={slug} />
        </Part>
      ) : null}
    </>
  );
}
