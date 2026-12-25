"use client";
import { useState } from "react";
import { explain, post } from "@/api/browser";
import type { Tenant } from "@/api/types";
import { tooMany } from "@/lib/format";
import { INSTALL_REFUSAL, isGithubUrl } from "@/lib/github-app";
import { Button } from "@/ui/button";
import { FormProblem } from "@/ui/form";
import { withStepUp } from "@/ui/step-up";

export function Install({ organizations }: { organizations: Tenant[] }) {
  const [going, setGoing] = useState<string | null>(null);
  const [problem, setProblem] = useState<string | null>(null);

  async function install(slug: string) {
    setGoing(slug);
    setProblem(null);
    const result = await withStepUp(() => post<{ install_url: string }>(`/api/v1/tenants/${encodeURIComponent(slug)}/github/installation-url`));
    if (result.ok && isGithubUrl(result.value.install_url)) return location.assign(result.value.install_url);
    setGoing(null);
    if (result.ok) return setProblem("The controller gave an address that is not GitHub's.");
    const why = INSTALL_REFUSAL[result.error.details?.reason ?? ""];
    setProblem(`${slug} was not connected. ${why ?? (result.error.status === 429 ? tooMany(result.error) : explain(result.error))}`);
  }

  if (!organizations.length) return <p>You administer no organization. Ask an administrator of yours to connect it.</p>;
  return (
    <>
      <ul className="border-t border-edge">
        {organizations.map(({ slug, kind }) => (
          <li key={slug} className="flex flex-wrap items-center gap-x-6 gap-y-2 border-b border-line py-2.5">
            <p className="min-w-0 flex-1 basis-40">
              <span className="font-semibold break-words">{slug}</span>
              {kind === "personal" ? <span className="block text-small text-quiet">Your personal namespace, for your own GitHub account</span> : null}
            </p>
            <Button busy={going !== null} onClick={() => install(slug)}>
              {going === slug ? "Going to GitHub…" : "Install on GitHub"}
              <span className="sr-only"> for {slug}</span>
            </Button>
          </li>
        ))}
      </ul>
      <FormProblem>{problem}</FormProblem>
    </>
  );
}
