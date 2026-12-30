import type { Metadata } from "next";
import { cache } from "react";
import type { PlatformStorage, Storage, StorageClasses, StorageItem, StorageLimits } from "@/api/administration";
import { WithRail } from "@/components/page/layouts";
import { Load, Problem } from "@/components/page/load";
import { Fact, Facts, Section } from "@/components/page/section";
import { TableSkeleton } from "@/components/table/skeleton";
import { buttonVariants } from "@/components/ui/button";
import { TriangleAlertIcon } from "@/components/ui/icons";
import { Link } from "@/components/ui/link";
import { OrganizationPage } from "@/features/organization/page";
import { CleanUp } from "@/features/storage/clean-up";
import { LimitsForm } from "@/features/storage/limits-form";
import { Waiting } from "@/features/storage/waiting";
import { Parts, StorageByRepository } from "@/features/storage/repositories";
import { Trend } from "@/features/storage/trend";
import { days } from "@/lib/amounts";
import { bytes, count, utc } from "@/lib/format";
import { organizationHref } from "@/lib/places";
import { read, required } from "@/server/controller";
import { organization, repositoryPath, standing, tenantPath } from "@/server/organizations";

export const metadata: Metadata = { title: "Storage" };

/** Artifacts named in the rail. */
const NAMED = 5;

const CLASSES: Record<Exclude<keyof StorageClasses, "counted">, { label: string; hint: string }> = {
  artifacts: { label: "Artifacts", hint: "Files that runs stored." },
  logs: { label: "Logs", hint: "What jobs printed." },
  uploads: { label: "Unfinished uploads", hint: "Files that belong to no artifact yet." },
  remote_cache: { label: "Shared caches", hint: "Copies that workers fetch from each other." },
  worker_cache: { label: "Caches on workers", hint: "On the machines of its own pools." },
};

/** The bar and the heading ask for the same. */
const storageOf = cache((slug: string) => read<Storage>(`${tenantPath(slug)}/storage`));
const stored = ({ classes }: Storage) => classes.artifacts + classes.uploads + classes.logs;

export default async function StoragePage({ params, searchParams }: PageProps<"/organizations/[slug]/storage">) {
  const [{ slug }, { edit }] = await Promise.all([params, searchParams]);
  const one = typeof edit === "string" && edit ? edit : null;
  return (
    <OrganizationPage
      slug={slug}
      section="storage"
      title={one ? `Limits of ${one}` : "Storage"}
      facts={one ? "They can only be lower than the organization's." : () => Kept({ slug })}
      actions={
        one ? (
          <Link href={organizationHref(slug, "storage")} className={buttonVariants({ size: "sm" })}>
            All storage
          </Link>
        ) : null
      }
      skeleton={<TableSkeleton label="Reading the storage" rows={8} columns={4} />}
    >
      {() => (one ? OfRepository({ slug, name: one }) : OfAll({ slug }))}
    </OrganizationPage>
  );
}

async function Kept({ slug }: { slug: string }) {
  const found = await storageOf(slug);
  if (!found.ok) return null;
  const { log_retention_ms, artifact_retention_ms } = found.value.effective;
  return `Logs are kept ${days(log_retention_ms)}, artifacts at most ${days(artifact_retention_ms)}.`;
}

async function OfRepository({ slug, name }: { slug: string; name: string }) {
  const storage = await required(await storageOf(slug));
  return (
    <Load of={storage} what={`the storage of ${name}`} needs={`It takes the role administrator in ${slug}.`}>
      {({ repos, effective }) => {
        const repo = repos.find((each) => each.name === name);
        if (!repo) return <Problem fault={{ status: 404, code: "not_found", message: `${slug} has no repository called ${name}.` }} what="its limits" />;
        const { artifact_bytes, log_bytes } = repo.usage;
        return (
          <WithRail
            rail={
              <Section title="Stored now">
                <Facts>
                  <Fact label="Artifacts">{bytes(artifact_bytes)}</Fact>
                  <Fact label="Logs">{bytes(log_bytes)}</Fact>
                  <Fact label="Together">{bytes(artifact_bytes + log_bytes)}</Fact>
                </Facts>
              </Section>
            }
          >
            <Waiting path={`${repositoryPath(slug, name)}/storage/shorter`} subject={name} above="the organization" waiting={repo.waiting} />
            <div className="-mt-px">
              <LimitsForm key={JSON.stringify([repo.policy, repo.waiting])} path={`${repositoryPath(slug, name)}/storage`} subject={name} policy={repo.policy} above={effective} effective={repo.effective} repository />
            </div>
          </WithRail>
        );
      }}
    </Load>
  );
}

async function OfAll({ slug }: { slug: string }) {
  const { platform, outside } = await standing(slug);
  const [storage, defaults, found] = await Promise.all([
    storageOf(slug).then(required),
    // Only the platform sets an organization's own limits, and only it can read what they fall back to.
    platform ? read<PlatformStorage>("/api/v1/admin/storage") : null,
    organization(slug),
  ]);
  const personal = found.ok && found.value.kind === "personal";
  return (
    <Load of={storage} what={`the storage of ${slug}`} needs={`It takes the role administrator in ${slug}.`}>
      {(value) => (
        <>
          <Used storage={value} />
          <WithRail
            rail={
              <>
                <Section title={value.trend.length > 1 ? `The last ${value.trend.length} days` : "By day"}>
                  <Trend days={value.trend} />
                </Section>
                <Kinds storage={value} />
                <Leaving expiring={value.expiring} />
                <Largest items={value.largest} />
              </>
            }
          >
            <Section title="Repositories" aside={value.repos.length ? <Parts /> : null}>
              {value.repos.length ? <StorageByRepository slug={slug} repos={value.repos} /> : <p className="px-(--gutter) pb-5 text-muted-foreground">There is no repository yet.</p>}
            </Section>
            <Section title="Clean up" className="border-t-0!">
              <CleanUp slug={slug} path={`${outside ? `/api/v1/admin/tenants/${encodeURIComponent(slug)}` : tenantPath(slug)}/storage/cleanups`} platform={outside} repositories={value.repos.map(({ name }) => name)} cleanups={value.cleanups} />
            </Section>
            <Section title={`Limits of ${slug}`}>
              <Waiting path={defaults ? `/api/v1/admin/tenants/${encodeURIComponent(slug)}/storage/shorter` : null} subject={slug} above="the platform" waiting={value.waiting} />
              {defaults ? (
                <Load of={defaults} what="the platform's own limits">
                  {(all) => <LimitsForm key={JSON.stringify([value.policy, value.waiting])} path={`/api/v1/admin/tenants/${encodeURIComponent(slug)}/storage`} subject={slug} policy={value.policy} above={limitsOf(all, personal)} effective={value.effective} />}
                </Load>
              ) : (
                <OwnLimits limits={value.effective} />
              )}
            </Section>
          </WithRail>
        </>
      )}
    </Load>
  );
}

const limitsOf = (all: PlatformStorage, personal: boolean): StorageLimits => ({
  tenant_quota_bytes: personal ? all.personal_quota_bytes : all.tenant_quota_bytes,
  repo_quota_bytes: 0,
  log_retention_ms: all.log_retention_ms,
  artifact_retention_ms: all.artifact_retention_ms,
  soft_percent: all.soft_percent,
  hard_percent: all.hard_percent,
});

/** For an administrator of the organization, who cannot change them. */
const OwnLimits = ({ limits }: { limits: StorageLimits }) => (
  <div className="max-w-120">
    <Facts>
      <Fact label="Most it may store">{limits.tenant_quota_bytes ? bytes(limits.tenant_quota_bytes) : "No limit"}</Fact>
      <Fact label="Logs are kept">{days(limits.log_retention_ms)}</Fact>
      <Fact label="Artifacts are kept">at most {days(limits.artifact_retention_ms)}</Fact>
      <Fact label="Administrators are warned at">{limits.soft_percent}%</Fact>
      <Fact label="Artifacts are refused at">{limits.hard_percent}%</Fact>
    </Facts>
    <p className="px-(--gutter) pb-5 text-muted-foreground">An administrator of the platform changes these. Lower ones for a single repository are yours to set.</p>
  </div>
);

/** How full it is, and what happens next. */
function Used({ storage }: { storage: Storage }) {
  const { classes, effective, thresholds } = storage;
  const total = stored(storage);
  const quota = effective.tenant_quota_bytes;
  const { state } = thresholds;
  const share = (n: number) => `${Math.min(100, (100 * n) / quota)}%`;
  // Rounded down below the limit: 99.6 % is not full.
  const part = quota ? Math.floor((100 * total) / quota) : 0;
  return (
    <div className="border-t px-(--gutter) pt-4 pb-5">
      <p className="flex flex-wrap items-baseline gap-x-2">
        <span className="text-xl">{bytes(total)}</span>
        <span className="text-muted-foreground">{quota ? `of ${bytes(quota)}, ${part}%` : "stored. There is no limit but the controller's disk."}</span>
      </p>
      {quota ? (
        <>
          <div role="meter" aria-label="Storage used" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.min(100, part)} aria-valuetext={`${bytes(total)} of ${bytes(quota)}`} className="relative mt-3 flex h-2.5 gap-px bg-well outline outline-border">
            <span className={state === "hard" ? "bg-fail" : state === "soft" ? "bg-warn" : "bg-trace"} style={{ width: share(classes.artifacts + classes.uploads) }} />
            <span className={state === "hard" ? "bg-fail/60" : state === "soft" ? "bg-warn/60" : "bg-trace-dim"} style={{ width: share(classes.logs) }} />
            {[thresholds.soft_limit_bytes, thresholds.hard_limit_bytes].map((at, i) => (at < quota ? <span key={i} className="absolute -inset-y-1 w-px bg-foreground" style={{ left: share(at) }} /> : null))}
          </div>
          <div className="mt-2.5 flex flex-wrap gap-x-6 gap-y-1 text-muted-foreground">
            <p className={`flex items-start gap-2 ${state === "ok" ? "" : "text-foreground"}`}>
              {state === "ok" ? null : <TriangleAlertIcon className={`mt-0.5 size-4 shrink-0 ${state === "hard" ? "text-fail" : "text-warn"}`} />}
              {state === "hard"
                ? "Full: new artifacts are refused until something is removed or the limit is raised."
                : state === "soft"
                  ? `Nearly full: from ${bytes(thresholds.hard_limit_bytes)} on, new artifacts are refused.`
                  : `Administrators are warned at ${bytes(thresholds.soft_limit_bytes)}. From ${bytes(thresholds.hard_limit_bytes)} on, new artifacts are refused.`}
            </p>
          </div>
        </>
      ) : null}
    </div>
  );
}

function Kinds({ storage: { classes } }: { storage: Storage }) {
  return (
    <Section title="By kind">
      <dl className="flex flex-col gap-2.5 px-(--gutter) pb-4">
        {(Object.keys(CLASSES) as (keyof typeof CLASSES)[]).map((key) => (
          <div key={key} className="flex items-start justify-between gap-6">
            <dt className="min-w-0">
              {CLASSES[key].label}
              <span className="block text-xs text-muted-foreground">
                {CLASSES[key].hint}
                {(classes.counted as string[]).includes(key) ? "" : " Does not count."}
              </span>
            </dt>
            <dd className="shrink-0">{bytes(classes[key])}</dd>
          </div>
        ))}
      </dl>
    </Section>
  );
}

function Leaving({ expiring }: { expiring: Storage["expiring"] }) {
  const some = expiring.artifacts || expiring.logs;
  return (
    <Section title={`Deleted in the next ${days(expiring.window_ms)}`}>
      <p className="px-(--gutter) pb-4 text-muted-foreground">{some ? `${count(expiring.artifacts, "artifact")} (${bytes(expiring.artifact_bytes)}) and ${count(expiring.logs, "log")} (${bytes(expiring.log_bytes)}) reach their age. Pinned artifacts stay.` : "Nothing reaches its age."}</p>
      {expiring.soonest.length ? <Items label="Artifacts deleted next" items={expiring.soonest} /> : null}
    </Section>
  );
}

const Largest = ({ items }: { items: StorageItem[] }) => <Section title="Largest artifacts">{items.length ? <Items label="Largest artifacts" items={items} /> : <p className="px-(--gutter) pb-4 text-muted-foreground">No artifact is stored yet.</p>}</Section>;

const Items = ({ label, items }: { label: string; items: StorageItem[] }) => (
  <ul aria-label={label} className="flex flex-col gap-2.5 px-(--gutter) pb-4">
    {items.slice(0, NAMED).map(({ id, name, repo, bytes: size, expires_ms, pinned }) => (
      <li key={id} className="flex items-start justify-between gap-6">
        <span className="min-w-0">
          <span title={name} className="block truncate">
            {name}
          </span>
          <span className="block truncate text-xs text-muted-foreground">
            {repo ? `${repo}, ` : ""}
            {pinned ? "pinned, never deleted" : `deleted ${utc(expires_ms)}`}
          </span>
        </span>
        <span className="shrink-0">{bytes(size)}</span>
      </li>
    ))}
  </ul>
);
