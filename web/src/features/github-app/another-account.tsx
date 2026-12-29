"use client";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { explain, post } from "@/api/browser";
import { BusyButton } from "@/components/form/busy-button";
import { FormProblem } from "@/components/form/form-problem";
import { Disclosure } from "@/components/page/disclosure";
import { buttonVariants } from "@/components/ui/button";
import { INSTALL_REFUSAL, isGithubUrl } from "@/lib/github-app";
import { addRepositoriesHref } from "@/lib/places";

export interface Elsewhere {
  /** Where the App was installed. */
  account: string;
  /** Whose App it is. Null for a shared one, which belongs to none of them. */
  owner: string | null;
  tenant: string;
  install_url: string;
  /** Good for one of the two ways. */
  state: string;
}

/** The App was installed on an account nobody expected, and nothing is connected. The likely way on first, the other only by name. */
export function AnotherAccount({ installation, of: { account, owner, tenant, install_url, state } }: { installation: number; of: Elsewhere }) {
  const router = useRouter();
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);

  async function connect() {
    setBusy(true);
    setProblem(null);
    const result = await post("/api/v1/github/app/installation", { installation_id: installation, setup_action: "install", state, account });
    if (result.ok) return router.replace(addRepositoriesHref(tenant));
    setBusy(false);
    const { error } = result;
    setProblem(error.status === 404 ? "This took more than ten minutes, or was answered already. Start the installation again." : (INSTALL_REFUSAL[error.details?.reason ?? ""] ?? explain(error)));
  }

  return (
    <div className="flex flex-col gap-5">
      {isGithubUrl(install_url) ? (
        <a href={install_url} className={buttonVariants({ variant: "primary", size: "lg", className: "self-start" })}>
          {owner ? `Install it on ${owner}` : "Choose another account on GitHub"}
        </a>
      ) : null}
      <Disclosure title={`I do want ${account}`}>
        <p>
          Repositories you then add from {account} can be seen in {tenant}, by everybody who is given them there and by all its administrators.
        </p>
        <BusyButton busy={busy} onClick={connect} className="self-start">
          {busy ? "Connecting…" : `Connect ${account} to ${tenant}`}
        </BusyButton>
        <FormProblem>{problem}</FormProblem>
      </Disclosure>
      <p className="text-muted-foreground">If {account} was a slip, uninstall the App there too, in the settings of that account on GitHub.</p>
    </div>
  );
}
