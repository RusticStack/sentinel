"use client";
import type { Route } from "next";
import { explain, post } from "@/api/browser";
import { sentence } from "@/components/page/load";
import { buttonVariants } from "@/components/ui/button";
import { Link } from "@/components/ui/link";
import { tooMany } from "@/lib/format";
import { INSTALL_REFUSAL } from "@/lib/github-app";
import { addRepositoriesHref } from "@/lib/places";
import { AnotherAccount, type Elsewhere } from "./another-account";
import { Arrival, type Outcome } from "./arrival";
import { cameFrom } from "./way-back";

export const Installed = () => <Arrival working="Connecting the installation" at={1} handle={bind} />;

const on = (label: string, href: Route = cameFrom()) => (
  <Link href={href} className={buttonVariants({ variant: "primary", size: "lg" })}>
    {label}
  </Link>
);

async function bind({ installation_id, setup_action, state }: Record<string, string>): Promise<Outcome> {
  // Somebody who does not own the organization on GitHub can only ask for the installation.
  if (setup_action === "request") {
    return {
      title: "Waiting for an owner on GitHub",
      lead: "You asked for the installation. GitHub tells the owners of the organization, and one of them has to approve it there. Come back here afterwards to connect it.",
      next: on("Back to the installations"),
    };
  }
  if (!installation_id || !setup_action || !state) return refused("GitHub's answer is missing from this address. If you reloaded the page, the installation may be connected already.");
  const result = await post<{ tenant: string; account: string }>("/api/v1/github/app/installation", { installation_id: Number(installation_id), setup_action, state });
  if (result.ok) {
    const { account, tenant } = result.value;
    return { at: 2, title: `${account} is connected`, lead: `Its repositories can now be added to ${tenant}. You choose which.`, to: addRepositoriesHref(tenant), next: on("Choose repositories", addRepositoriesHref(tenant)) };
  }
  const { error } = result;
  if (error.details?.reason === "another_account") {
    const of = error.details as unknown as Elsewhere;
    return {
      title: `This is installed on ${of.account}`,
      lead: of.owner ? `The App belongs to ${of.owner}. Nothing is connected to ${of.tenant} yet.` : `You set up ${of.tenant}, and the account has another name. Nothing is connected yet.`,
      next: <AnotherAccount installation={Number(installation_id)} of={of} />,
    };
  }
  if (error.details?.reason === "link_github") {
    return {
      title: "Link your GitHub account first",
      lead: "Sentinel connects an installation only for somebody GitHub knows as its owner. Link your GitHub account, then install the App again.",
      next: on("Link it on your account page", "/account#github" as Route),
    };
  }
  const why = INSTALL_REFUSAL[error.details?.reason ?? ""];
  if (why) return refused(why);
  if (error.status === 404) return refused("This was started in another session or more than ten minutes ago, or it was finished already. Start the installation again.");
  return refused(error.status === 429 ? tooMany(error) : sentence(explain(error)));
}

const refused = (why: string): Outcome => ({ title: "The installation is not connected", lead: why, next: on("Back to the installations") });
