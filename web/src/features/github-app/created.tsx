"use client";
import { explain, post } from "@/api/browser";
import type { GithubAppFacts } from "@/api/types";
import { tooMany } from "@/lib/format";
import { buttonLook } from "@/ui/button";
import { Link } from "@/ui/link";
import { Arrival, type Outcome } from "./arrival";

export const Created = () => <Arrival working="Finishing the GitHub App" handle={create} />;

/** The code is worth the App's credentials. Only the controller exchanges it, and this page never sees them. */
async function create({ code, state }: Record<string, string>): Promise<Outcome> {
  if (!code || !state) return refused("GitHub's answer is missing from this address. If you reloaded the page, the App may be set up already.");
  const result = await post<{ app: GithubAppFacts }>("/api/v1/github/app/conversion", { code, state });
  if (result.ok) {
    return {
      title: `${result.value.app.name} is ready`,
      body: (
        <>
          <p>The controller keeps its keys and uses it from now on. Next, install it on the GitHub organization whose repositories Sentinel should build.</p>
          <Link href="/setup/github" className={buttonLook("primary")}>
            Connect an organization
          </Link>
        </>
      ),
    };
  }
  const { error } = result;
  if (error.status === 404) return refused("This was started in another session or more than ten minutes ago, or it was finished already. If GitHub created an App, delete it there, then start again.");
  return refused(error.status === 429 ? tooMany(error) : `${explain(error)}${/[.!?]$/.test(error.message) ? "" : "."}`);
}

const refused = (why: string): Outcome => ({
  title: "The App is not set up",
  body: (
    <>
      <p>{why}</p>
      <Link href="/setup/github" className={buttonLook("primary")}>
        Back to the GitHub App
      </Link>
    </>
  ),
});
