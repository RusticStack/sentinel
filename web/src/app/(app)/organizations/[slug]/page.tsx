import { Suspense } from "react";
import type { Organization, Storage } from "@/api/administration";
import { roleName } from "@/features/organization/words";
import { bytes, count, utc } from "@/lib/format";
import { organizationHref } from "@/lib/places";
import { read } from "@/server/controller";
import { organization, standing, tenantPath } from "@/server/organizations";
import { Callout } from "@/ui/callout";
import { Link } from "@/ui/link";
import { Problem } from "@/ui/load";
import { Fact, Facts, Part } from "@/ui/page";
import { Ago } from "@/ui/time";

export default async function OverviewPage({ params }: PageProps<"/organizations/[slug]">) {
  const { slug } = await params;
  const [found, { admin }] = await Promise.all([organization(slug), standing(slug)]);
  if (!found.ok) return null; // The frame says why.
  const it = found.value;
  return (
    <>
      {admin ? (
        <Suspense fallback={null}>
          <StorageNotice slug={slug} />
        </Suspense>
      ) : null}
      <Part title="About">
        <Facts>
          <Fact label="Kind">{it.kind === "personal" ? "Personal space" : "Organization"}</Fact>
          <Fact label="Your role">{it.role ? roleName(it.role) : "Not a member: you see it as a platform administrator"}</Fact>
          <Fact label="GitHub App">{it.github_installation ? "Installed" : "Not installed"}</Fact>
          <Fact label="Created">
            <time dateTime={new Date(it.created_ms).toISOString()}>{utc(it.created_ms)}</time>
          </Fact>
        </Facts>
      </Part>
      <Part title="Who belongs here">
        <Membership it={it} admin={admin} />
      </Part>
      {it.auto_join ? <AutoJoin {...it.auto_join} /> : null}
    </>
  );
}

function Membership({ it, admin }: { it: Organization; admin: boolean }) {
  if (it.kind === "personal") return <p className="max-w-prose">Only you. To work with others, create an organization.</p>;
  if (it.membership === "github") {
    return (
      <div className="max-w-prose space-y-2">
        <p>The members of the organization on GitHub. Its owners are administrators here, everybody else is an operator, and what each may do in a repository follows their permission there. People are added and removed on GitHub.</p>
        {it.github_sync ? <Confirmed {...it.github_sync} /> : null}
      </div>
    );
  }
  return (
    <div className="max-w-prose space-y-2">
      <p>
        {it.github_installation
          ? "The people its administrators add. Invitations by email are off, because the GitHub App is installed."
          : "The people its administrators add or invite by email."}
      </p>
      {admin ? (
        <p>
          <Link href={organizationHref(it.slug, "members")} className="underline">
            See the members
          </Link>
          {it.github_installation ? null : (
            <>
              {" "}
              or{" "}
              <Link href={organizationHref(it.slug, "invitations")} className="underline">
                invite somebody
              </Link>
            </>
          )}
          .
        </p>
      ) : null}
    </div>
  );
}

function Confirmed({ confirmed_ms, check_due, unanswered }: NonNullable<Organization["github_sync"]>) {
  const last = confirmed_ms ? (
    <>
      GitHub last confirmed your membership <Ago ms={confirmed_ms} />.
    </>
  ) : (
    "GitHub has not confirmed your membership yet."
  );
  if (unanswered) {
    return (
      <Callout tone="warn" title="GitHub does not answer about your membership.">
        <p>
          The last {count(unanswered, "check")} got no answer. {last} You keep the access you have for a limited time, and get nothing new until GitHub answers. Sentinel keeps trying.
        </p>
      </Callout>
    );
  }
  return (
    <p className="text-quiet">
      {last}
      {check_due ? " Another check is about to run." : null}
    </p>
  );
}

function AutoJoin({ applies, domains }: { applies: boolean; domains: string[] }) {
  if (!domains.length) return null;
  return (
    <Part title="Email domains that join by themselves" lead="Set in the controller's configuration, not here.">
      <p className="max-w-prose">
        {applies ? "Somebody who confirms an email address at " : "These domains are set, but have no effect here, because members come from GitHub or this is a personal space: "}
        <strong>{domains.join(", ")}</strong>
        {applies ? " becomes a reader of this organization." : "."}
      </p>
    </Part>
  );
}

/** The warning about storage that still stands: an administrator should not have to look for it. */
async function StorageNotice({ slug }: { slug: string }) {
  const storage = await read<Storage>(`${tenantPath(slug)}/storage`);
  if (!storage.ok) {
    return (
      <div className="mb-8">
        <Problem fault={storage.error} what="whether storage is running out" />
      </div>
    );
  }
  const { notice, thresholds } = storage.value;
  if (!notice && thresholds.state === "ok") return null;
  return (
    <div className="mb-8">
      <Callout
        tone="warn"
        title={thresholds.state === "hard" ? "Storage is full. New artifacts are refused." : thresholds.state === "soft" ? "Storage is running out." : "Storage was running out."}
      >
        {notice ? (
          <p>
            {bytes(notice.used_bytes)} of {bytes(notice.limit_bytes)} were used when {notice.delivery === "mail" ? "the administrators were told by email" : "this was noticed"} <Ago ms={notice.notified_ms} />.
          </p>
        ) : null}
        <Link href={organizationHref(slug, "storage")} className="underline">
          See what is stored
        </Link>
      </Callout>
    </div>
  );
}
