import type { Metadata } from "next";
import Form from "next/form";
import type { SecretBindings, Secrets } from "@/api/administration";
import { Bindings, SecretTable, SetSecret } from "@/features/organization/secrets";
import { organizationHref } from "@/lib/places";
import { read, required } from "@/server/controller";
import { repositoriesOf, standing, tenantPath } from "@/server/organizations";
import { buttonLook } from "@/ui/button";
import { Field } from "@/ui/field";
import { Link } from "@/ui/link";
import { Load, Problem } from "@/ui/load";
import { Nothing, Part } from "@/ui/page";

export const metadata: Metadata = { title: "Secrets" };

export default async function SecretsPage({ params, searchParams }: PageProps<"/organizations/[slug]/secrets">) {
  const [{ slug }, { repo: asked }] = await Promise.all([params, searchParams]);
  const [{ admin }, { repositories, fault }] = await Promise.all([standing(slug), repositoriesOf(slug)]);
  // Only administrators have the organization's own secrets; everybody else starts with a repository.
  const repo = (typeof asked === "string" && asked) || (admin ? null : (repositories[0]?.name ?? null));
  const base = tenantPath(slug);
  const query = repo ? `?repo=${encodeURIComponent(repo)}&limit=100` : "?limit=100";
  const readable = admin || repo !== null;
  const [secrets, bindings, shared] = await Promise.all([
    readable ? read<Secrets>(`${base}/secrets${query}`).then(required) : null,
    repo ? read<SecretBindings>(`${base}/secret-bindings${query}`) : null,
    // What a repository may use of the organization's: only an administrator can read which those are.
    repo && admin ? read<Secrets>(`${base}/secrets?limit=100`) : null,
  ]);
  return (
    <>
      <Part title="Secrets" lead="Values go in and never come out: not here, not over the API. A job gets a secret only if its pipeline asks for the name and the secret is connected to it.">
        <Form action={organizationHref(slug, "secrets")} className="flex items-end gap-3">
          <Field label="Secrets of" className="w-full max-w-64">
            {(wiring) => (
              <select key={repo} {...wiring} name="repo" defaultValue={repo ?? ""} className="field">
                {admin ? <option value="">The whole organization</option> : null}
                {repositories.map(({ id, name }) => (
                  <option key={id} value={name}>
                    {name}
                  </option>
                ))}
              </select>
            )}
          </Field>
          <button type="submit" className={buttonLook()}>
            Show
          </button>
        </Form>
        {fault ? (
          <div className="mt-3">
            <Problem fault={fault} what="the list of repositories" />
          </div>
        ) : null}
      </Part>
      {secrets ? (
        <>
          <Part title={repo ? `Secrets of ${repo}` : "Secrets of the whole organization"} lead={repo ? null : "A repository can use one of these only after you allow it to."}>
            <Load of={secrets} what="the secrets">
              {({ secrets: list, next }) => (
                <>
                  {list.length ? (
                    <SecretTable slug={slug} repo={repo} secrets={list} repositories={repositories.map(({ name }) => name)} />
                  ) : (
                    <Nothing>There is none yet.</Nothing>
                  )}
                  {next ? <p className="mt-3 text-quiet">Only the first 100 are shown. The command line lists all: sentinel secret list.</p> : null}
                </>
              )}
            </Load>
          </Part>
          {secrets.ok ? (
            <Part title="Set a secret">
              <SetSecret key={repo} slug={slug} repo={repo} existing={secrets.value.secrets} />
            </Part>
          ) : null}
          {repo && bindings ? (
            <Part title={`Which jobs of ${repo} get a secret`} lead="Without a connection here, a job that asks for a secret fails.">
              <Load of={bindings} what="which jobs get a secret">
                {({ bindings: list }) => (
                  <Bindings
                    slug={slug}
                    repo={repo}
                    bindings={list}
                    own={secrets.ok ? secrets.value.secrets.filter(({ active }) => active) : []}
                    shared={shared?.ok ? shared.value.secrets.filter(({ active }) => active) : null}
                  />
                )}
              </Load>
              {admin ? (
                <p className="mt-4 max-w-prose text-quiet">
                  To use a secret of the whole organization, first{" "}
                  <Link href={organizationHref(slug, "secrets")} className="underline">
                    allow {repo} to use it
                  </Link>
                  .
                </p>
              ) : null}
            </Part>
          ) : null}
        </>
      ) : (
        <Nothing>You were given no repository yet, so there are no secrets you could see.</Nothing>
      )}
    </>
  );
}
