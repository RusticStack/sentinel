"use client";
import { explain, post } from "@/api/browser";
import { tooMany } from "@/lib/format";
import { INSTALL_REFUSAL } from "@/lib/github-app";
import { buttonLook } from "@/ui/button";
import { Link } from "@/ui/link";
import { Arrival, type Outcome } from "./arrival";

export const Installed = () => <Arrival working="Connecting the installation" handle={bind} />;

async function bind({ installation_id, setup_action, state }: Record<string, string>): Promise<Outcome> {
  // Somebody who does not own the organization on GitHub can only ask for the installation.
  if (setup_action === "request") {
    return {
      title: "Waiting for an owner on GitHub",
      body: (
        <>
          <p>You asked for the installation. An owner of the GitHub organization has to approve it there, and then an administrator connects it here.</p>
          <Back />
        </>
      ),
    };
  }
  if (!installation_id || !setup_action || !state) return refused("GitHub's answer is missing from this address. If you reloaded the page, the installation may be connected already.");
  const result = await post<{ tenant: string; account: string }>("/api/v1/github/app/installation", { installation_id: Number(installation_id), setup_action, state });
  if (result.ok) {
    return {
      title: `${result.value.account} is connected`,
      body: (
        <>
          <p>
            The installation belongs to <strong>{result.value.tenant}</strong> now. Next, an operator adds each repository that Sentinel should build. That is
            done on the controller's host, while the controller is stopped, with <code className="font-mono text-small">sentinel admin source create</code> and{" "}
            <code className="font-mono text-small">sentinel admin source bind</code>.
          </p>
          <Link href="/" className={buttonLook("primary")}>
            Go to runs
          </Link>
        </>
      ),
    };
  }
  const { error } = result;
  if (error.details?.reason === "link_github") {
    return {
      title: "Link your GitHub account first",
      body: (
        <>
          <p>Sentinel connects an installation only for somebody GitHub knows as its owner. Link your GitHub account, then install the App again.</p>
          <Link href="/account#github" className={buttonLook("primary")}>
            Link it on your account page
          </Link>
        </>
      ),
    };
  }
  const why = INSTALL_REFUSAL[error.details?.reason ?? ""];
  if (why) return refused(why);
  if (error.status === 404) return refused("This was started in another session or more than ten minutes ago, or it was finished already. Start the installation again.");
  return refused(error.status === 429 ? tooMany(error) : `${explain(error)}${/[.!?]$/.test(error.message) ? "" : "."}`);
}

const Back = () => (
  <Link href="/setup/github" className={buttonLook("primary")}>
    Back to the GitHub App
  </Link>
);

const refused = (why: string): Outcome => ({
  title: "The installation is not connected",
  body: (
    <>
      <p>{why}</p>
      <Back />
    </>
  ),
});
