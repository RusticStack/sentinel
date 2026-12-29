import type { GithubApp, InstalledApp } from "@/api/types";
import { Refresh } from "@/components/shell/changes";
import { buttonVariants } from "@/components/ui/button";
import { Empty } from "@/components/ui/empty";
import { Link } from "@/components/ui/link";
import { organizationHref } from "@/lib/places";
import { read } from "@/server/controller";
import { tenantPath } from "@/server/organizations";
import { ConnectInstalled, InstallButton } from "./install";

/** An organization that GitHub shows nothing to: what is next, wherever its administrator left off. */
export async function NotInstalled({ slug, app, className }: { slug: string; /** Null where it could not be read or there is none. */ app: GithubApp["app"]; className?: string }) {
  if (!app?.usable) {
    return (
      <Empty
        className={className}
        title={`${slug} is not connected to GitHub`}
        action={
          <Link href={organizationHref(slug, "github")} className={buttonVariants({ variant: "primary" })}>
            Connect GitHub
          </Link>
        }
      >
        An owner of the organization on GitHub installs its App there. Then its repositories are listed here.
      </Empty>
    );
  }
  // The visit to GitHub may have ended there: in a closed tab, or with an owner who had to approve it.
  const found = app.shared ? null : await read<InstalledApp>(`${tenantPath(slug)}/github/app/installation`);
  const account = found?.ok ? found.value.account : null;
  return (
    <>
      <Refresh on={["shown"]} at={Date.now()} />
      {account ? (
        <Empty className={className} title={`${app.name} is installed on ${account}`} action={<ConnectInstalled slug={slug} account={account} />}>
          Connect it to {slug}, and then choose which of its repositories Sentinel builds.
        </Empty>
      ) : (
        <Empty className={className} title={`${app.name} is not installed on GitHub yet`} action={<InstallButton slug={slug} />}>
          An owner of {app.shared ? "the organization" : app.owner} installs it there and chooses which repositories Sentinel may see.
          {app.shared ? null : " Somebody else can only ask for it. Once an owner has approved it, this page shows it."}
        </Empty>
      )}
    </>
  );
}
