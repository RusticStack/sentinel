"use client";
import { explain, post } from "@/api/browser";
import type { GithubAppFacts } from "@/api/types";
import { sentence } from "@/components/page/load";
import { buttonVariants } from "@/components/ui/button";
import { Link } from "@/components/ui/link";
import { tooMany } from "@/lib/format";
import { Arrival, type Outcome } from "./arrival";

export const Created = () => <Arrival working="Finishing the GitHub App" at={0} handle={create} />;

const on = (label: string) => (
  <Link href="/setup/github" className={buttonVariants({ variant: "primary", size: "lg" })}>
    {label}
  </Link>
);

/** The code is worth the App's credentials. Only the controller exchanges it, and this page never sees them. */
async function create({ code, state }: Record<string, string>): Promise<Outcome> {
  if (!code || !state) return refused("GitHub's answer is missing from this address. If you reloaded the page, the App may be set up already.");
  const result = await post<{ app: GithubAppFacts }>("/api/v1/github/app/conversion", { code, state });
  if (result.ok) {
    return {
      at: 1,
      title: `${result.value.app.name} is ready`,
      lead: "The controller keeps its keys and uses it from now on. Next, install it on the GitHub organization whose repositories Sentinel should build.",
      next: on("Install it"),
    };
  }
  const { error } = result;
  if (error.status === 404) return refused("This was started in another session or more than ten minutes ago, or it was finished already. If GitHub created an App, delete it there, then start again.");
  return refused(error.status === 429 ? tooMany(error) : sentence(explain(error)));
}

const refused = (why: string): Outcome => ({ title: "The App is not set up", lead: why, next: on("Back to the first step") });
