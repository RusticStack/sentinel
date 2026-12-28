"use client";
import { useState } from "react";
import { explain } from "@/api/browser";
import type { Installation } from "@/api/sources";
import type { Tenant } from "@/api/types";
import { BusyButton } from "@/components/form/busy-button";
import { FormProblem } from "@/components/form/form-problem";
import { buttonVariants } from "@/components/ui/button";
import { Link } from "@/components/ui/link";
import { useAccessChange } from "@/features/organization/reason";
import { count, tooMany } from "@/lib/format";
import { INSTALL_REFUSAL, isGithubUrl } from "@/lib/github-app";
import { addRepositoriesHref } from "@/lib/places";

export interface Connectable {
  slug: string;
  kind: Tenant["kind"];
  /** Null when this could not be read. */
  installations: Installation[] | null;
}

export function Install({ organizations }: { organizations: Connectable[] }) {
  const { send } = useAccessChange();
  const [going, setGoing] = useState<string | null>(null);
  const [problem, setProblem] = useState<string | null>(null);

  async function install(slug: string) {
    setGoing(slug);
    setProblem(null);
    const result = await send<{ install_url: string }>("install", `/api/v1/tenants/${encodeURIComponent(slug)}/github/installation-url`, { method: "POST" });
    if (result.ok && isGithubUrl(result.value.install_url)) return location.assign(result.value.install_url);
    setGoing(null);
    if (result.ok) return setProblem("The controller gave an address that is not GitHub's.");
    const why = INSTALL_REFUSAL[result.error.details?.reason ?? ""];
    setProblem(`${slug} was not connected. ${why ?? (result.error.status === 429 ? tooMany(result.error) : explain(result.error))}`);
  }

  if (!organizations.length) return <p>You administer no organization. Ask an administrator of yours to connect it.</p>;
  const none = organizations.every(({ installations }) => !installations?.length);
  return (
    <>
      <ul className="border-t">
        {organizations.map(({ slug, kind, installations }, i) => {
          const connected = installations?.length;
          return (
            <li key={slug} className="flex flex-wrap items-center gap-x-6 gap-y-2 py-2.5 not-first:border-t">
              <div className="min-w-0 flex-1 basis-48">
                <p className="font-medium wrap-anywhere">{slug}</p>
                {connected ? (
                  installations.map((each) => <State key={each.id} of={each} slug={slug} />)
                ) : (
                  <p className="text-muted-foreground">{installations ? (kind === "personal" ? "Your own namespace, for your GitHub account" : "Not connected") : "Its connections could not be read"}</p>
                )}
              </div>
              <div className="flex gap-2">
              {connected ? (
                <Link href={addRepositoriesHref(slug)} className={buttonVariants()}>
                  Add repositories<span className="sr-only"> to {slug}</span>
                </Link>
              ) : null}
              <BusyButton variant={connected ? "ghost" : none && i === 0 ? "primary" : "secondary"} busy={going !== null} onClick={() => install(slug)}>
                {going === slug ? "Going to GitHub…" : connected ? "Another account" : "Install on GitHub"}
                <span className="sr-only"> for {slug}</span>
              </BusyButton>
              </div>
            </li>
          );
        })}
      </ul>
      <FormProblem>{problem}</FormProblem>
    </>
  );
}

function State({ of: { account, state, repositories, settings_url }, slug }: { of: Installation; /** Whose name stands above it. */ slug: string }) {
  if (state === "active") {
    return (
      <p className="text-muted-foreground">
        {account === slug ? (repositories ? "" : "Connected, ") : `${account} on GitHub, `}
        {repositories ? `${count(repositories, "repository", "repositories")} added` : "no repository added yet"}
      </p>
    );
  }
  return (
    <p className="text-warn">
      {account} on GitHub {state === "suspended" ? "has suspended the App" : "has not accepted its new permissions"}.{" "}
      <a href={settings_url} className="underline">
        Open it on GitHub
      </a>
    </p>
  );
}
