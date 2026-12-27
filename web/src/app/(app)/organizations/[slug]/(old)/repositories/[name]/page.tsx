import type { Metadata } from "next";
import type { Source } from "@/api/administration";
import { ReasonField } from "@/features/organization/reason";
import { GiveAccess } from "@/features/organization/repositories";
import { durationsHref, flakyHref, organizationHref, searchLogsHref } from "@/lib/places";
import { feedHref } from "@/lib/routes";
import { read, required } from "@/server/controller";
import { membersOf, organization, repositoryPath, standing } from "@/server/organizations";
import { Callout } from "@/ui/callout";
import { Link } from "@/ui/link";
import { Load } from "@/ui/load";
import { Fact, Facts, Nothing, Part } from "@/ui/page";

export async function generateMetadata({ params }: PageProps<"/organizations/[slug]/repositories/[name]">): Promise<Metadata> {
  return { title: decodeURIComponent((await params).name) };
}

export default async function RepositoryPage({ params }: PageProps<"/organizations/[slug]/repositories/[name]">) {
  const { slug, name: raw } = await params;
  const name = decodeURIComponent(raw);
  const repo = `${slug}/${name}`;
  const { admin } = await standing(slug);
  const [source, members, found] = await Promise.all([read<Source>(`${repositoryPath(slug, name)}/source`).then(required), admin ? membersOf(slug) : null, organization(slug)]);
  const links = [
    { label: "Runs", href: feedHref({ repo }) },
    { label: "Durations", href: durationsHref({ repo }) },
    { label: "Flaky tests", href: flakyHref({ repo }) },
    { label: "Log search", href: searchLogsHref({ repo }) },
    ...(admin
      ? [
          { label: "Secrets", href: organizationHref(slug, "secrets", { repo: name }) },
          { label: "Storage limits", href: organizationHref(slug, "storage", { edit: name }) },
        ]
      : []),
  ];
  return (
    <>
      <Part title={name}>
        <ul className="flex flex-wrap gap-x-5 gap-y-1">
          {links.map(({ label, href }) => (
            <li key={label}>
              <Link href={href} className="underline">
                {label}
              </Link>
            </li>
          ))}
        </ul>
      </Part>
      <Part title="Where its code comes from">
        <Load of={source} what={`where the code of ${name} comes from`}>
          {(value) =>
            value.bound ? (
              <div className="space-y-4">
                {value.revoked ? <Callout tone="warn" title="This connection was revoked.">No new run starts until somebody connects the repository again.</Callout> : null}
                <Facts>
                  <Fact label="Git server">
                    <span className="break-all">{value.remote}</span>
                  </Fact>
                  <Fact label="Branches and tags that start runs">{value.allowed_refs.length ? value.allowed_refs.join(", ") : "None"}</Fact>
                  <Fact label="Pipeline file">
                    <code className="font-mono text-small">{value.pipeline_path}</code>
                  </Fact>
                  <Fact label="Server identity">{value.trust_pinned ? "Pinned" : "Checked against public certificates"}</Fact>
                </Facts>
              </div>
            ) : (
              <Nothing>It is not connected to a Git server yet, so nothing starts runs. Somebody with access to the controller's machine connects it with sentinel admin source.</Nothing>
            )
          }
        </Load>
      </Part>
      {members ? (
        <Part title="Who may use it" lead="Administrators may always. Everybody else needs to be given access, one by one.">
            <ReasonField />
            <Load of={members} what={`the members of ${slug}`}>
              {({ members: all, complete }) => {
                const open = all.filter(({ role, source }) => role !== "admin" && source === "app");
                return open.length ? (
                  <GiveAccess slug={slug} repository={name} members={open} complete={complete} />
                ) : (
                  <Nothing>
                    {found.ok && found.value.membership === "github"
                      ? "What people may do here follows their permission on GitHub. Service accounts would be listed here, but there is none."
                      : "Everybody in this organization is an administrator, so there is nobody to give access to."}
                  </Nothing>
                );
              }}
            </Load>
        </Part>
      ) : null}
    </>
  );
}
