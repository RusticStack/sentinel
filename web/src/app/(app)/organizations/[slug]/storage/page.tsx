import type { Metadata } from "next";
import type { PlatformStorage, Storage, StorageItem, StorageLimits } from "@/api/administration";
import { LimitsForm } from "@/features/storage/limits-form";
import { Trend } from "@/features/storage/trend";
import { days } from "@/lib/amounts";
import { bytes, count, utc } from "@/lib/format";
import { organizationHref } from "@/lib/places";
import { read, required } from "@/server/controller";
import { organization, repositoryPath, standing, tenantPath } from "@/server/organizations";
import { Link } from "@/ui/link";
import { Load } from "@/ui/load";
import { Meter } from "@/ui/meter";
import { Fact, Facts, Nothing, Part } from "@/ui/page";
import { StateMark } from "@/ui/state";
import { Actions, Cell, Name, Row, Table } from "@/ui/table";

export const metadata: Metadata = { title: "Storage" };

const CLASSES: Record<string, { label: string; hint: string }> = {
  artifacts: { label: "Artifacts", hint: "Files that runs stored." },
  uploads: { label: "Uploads", hint: "Files that belong to no artifact yet." },
  logs: { label: "Logs", hint: "What jobs printed." },
  remote_cache: { label: "Shared caches", hint: "Copies of caches that workers fetch from each other." },
  worker_cache: { label: "Caches on workers", hint: "On the machines of this organization's own pools." },
};

export default async function StoragePage({ params, searchParams }: PageProps<"/organizations/[slug]/storage">) {
  const [{ slug }, { edit }] = await Promise.all([params, searchParams]);
  const { platform } = await standing(slug);
  const [storage, defaults, found] = await Promise.all([
    read<Storage>(`${tenantPath(slug)}/storage`).then(required),
    // Only the platform sets an organization's own limits, and only it can read what they fall back to.
    platform ? read<PlatformStorage>("/api/v1/admin/storage") : null,
    organization(slug),
  ]);
  const personal = found.ok && found.value.kind === "personal";
  return (
    <Load of={storage} what={`the storage of ${slug}`}>
      {(value) => {
        const edited = value.repos.find(({ name }) => name === edit);
        return (
          <>
            {edited ? (
              <Part
                title={`Limits of ${edited.name}`}
                lead="They can only be lower than the organization's."
                action={
                  <Link href={organizationHref(slug, "storage")} className="underline">
                    Back to all of {slug}
                  </Link>
                }
              >
                <LimitsForm key={JSON.stringify(edited.policy)} path={`${repositoryPath(slug, edited.name)}/storage`} subject={edited.name} policy={edited.policy} above={value.effective} repository />
              </Part>
            ) : (
              <>
                <Used storage={value} />
                <Part title="By day">
                  <Trend days={value.trend} />
                </Part>
                <Leaving storage={value} />
              </>
            )}
            <Repositories slug={slug} storage={value} />
            {defaults && !edited ? (
              <Part title={`Limits of ${slug}`} lead="Only administrators of the platform can change these.">
                <Load of={defaults} what="the platform's own limits">
                  {(all) => (
                    <LimitsForm key={JSON.stringify(value.policy)} path={`/api/v1/admin/tenants/${encodeURIComponent(slug)}/storage`} subject={slug} policy={value.policy} above={limitsOf(all, personal)} />
                  )}
                </Load>
              </Part>
            ) : null}
          </>
        );
      }}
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

function Used({ storage }: { storage: Storage }) {
  const { classes, effective, thresholds } = storage;
  const total = classes.artifacts + classes.uploads + classes.logs;
  const quota = effective.tenant_quota_bytes;
  const { state } = thresholds;
  return (
    <Part title="Storage">
      <div className="space-y-5">
        <div className="space-y-2">
          <p className="text-title">{quota ? `${bytes(total)} of ${bytes(quota)}` : bytes(total)}</p>
          {quota ? (
            <>
              <Meter value={total} of={quota} label={`${total < quota ? Math.min(99, Math.round((100 * total) / quota)) : Math.floor((100 * total) / quota)}% of the quota`} tone={state === "hard" ? "text-fail" : state === "soft" ? "text-warn" : "text-ink"} />
              <p className="flex items-start gap-2">
                {state === "ok" ? null : <StateMark state={state === "hard" ? "failed" : "infra_failed"} className="mt-1 size-4" />}
                {state === "hard"
                  ? "Full: new artifacts are refused until something is removed or the quota is raised."
                  : state === "soft"
                    ? `Nearly full: from ${bytes(thresholds.hard_limit_bytes)} on, new artifacts are refused.`
                    : `Administrators are warned at ${bytes(thresholds.soft_limit_bytes)}. New artifacts are refused from ${bytes(thresholds.hard_limit_bytes)} on.`}
              </p>
            </>
          ) : (
            <p>There is no quota. The controller's disk is the limit.</p>
          )}
        </div>
        <Facts>
          <Fact label="Logs are kept">{days(effective.log_retention_ms)}</Fact>
          <Fact label="Artifacts are kept">at most {days(effective.artifact_retention_ms)}</Fact>
        </Facts>
        <Table caption="Stored by kind" columns={["Kind", "What it is", { label: "Stored", number: true }]}>
          {Object.entries(CLASSES).flatMap(([key, { label, hint }]) => {
            const size = classes[key];
            if (typeof size !== "number") return [];
            return [
              <Row key={key}>
                <Name>{label}</Name>
                <Cell label="What it is">
                  {hint}
                  {classes.counted.includes(key) ? null : <span className="text-quiet"> Not counted against the quota.</span>}
                </Cell>
                <Cell label="Stored" number>
                  {bytes(size)}
                </Cell>
              </Row>,
            ];
          })}
        </Table>
      </div>
    </Part>
  );
}

function Leaving({ storage: { expiring, largest } }: { storage: Storage }) {
  return (
    <>
      <Part title="Deleted in the next 7 days">
        <p>
          {expiring.artifacts || expiring.logs
            ? `${count(expiring.artifacts, "artifact")} (${bytes(expiring.artifact_bytes)}) and ${count(expiring.logs, "log")} (${bytes(expiring.log_bytes)}) reach their age. Pinned artifacts stay.`
            : "Nothing reaches its age."}
        </p>
        {expiring.soonest.length ? (
          <div className="mt-3">
            <Items caption="Artifacts that are deleted next" items={expiring.soonest} />
          </div>
        ) : null}
      </Part>
      <Part title="Largest artifacts">{largest.length ? <Items caption="Largest artifacts" items={largest} /> : <Nothing>No artifact is stored yet.</Nothing>}</Part>
    </>
  );
}

function Items({ caption, items }: { caption: string; items: StorageItem[] }) {
  return (
    <Table caption={caption} columns={["Artifact", "Repository", { label: "Size", number: true }, { label: "Deleted", number: true }]}>
      {items.map(({ id, name, repo, bytes: size, expires_ms, pinned }) => (
        <Row key={id}>
          <Name>
            <span className="break-all">{name}</span>
          </Name>
          <Cell label="Repository">{repo ?? "None"}</Cell>
          <Cell label="Size" number>
            {bytes(size)}
          </Cell>
          <Cell label="Deleted" number>
            {pinned ? "Never: it is pinned" : <time dateTime={new Date(expires_ms).toISOString()}>{utc(expires_ms)}</time>}
          </Cell>
        </Row>
      ))}
    </Table>
  );
}

function Repositories({ slug, storage }: { slug: string; storage: Storage }) {
  return (
    <Part title="Repositories">
      {storage.repos.length ? (
        <Table caption={`Storage of the repositories of ${slug}`} columns={["Repository", { label: "Artifacts", number: true }, { label: "Logs", number: true }, "Quota", "Kept", { label: "Actions", silent: true }]}>
          {storage.repos.map(({ id, name, usage, effective }) => (
            <Row key={id}>
              <Name>
                <span className="break-all">{name}</span>
              </Name>
              <Cell label="Artifacts" number>
                {bytes(usage.artifact_bytes)}
              </Cell>
              <Cell label="Logs" number>
                {bytes(usage.log_bytes)}
              </Cell>
              <Cell label="Quota">{effective.repo_quota_bytes ? bytes(effective.repo_quota_bytes) : <span className="text-quiet">the organization's</span>}</Cell>
              <Cell label="Kept">
                Logs {days(effective.log_retention_ms)}, artifacts {days(effective.artifact_retention_ms)}
              </Cell>
              <Actions>
                <Link href={organizationHref(slug, "storage", { edit: name })} className="underline">
                  Change limits<span className="sr-only"> of {name}</span>
                </Link>
              </Actions>
            </Row>
          ))}
        </Table>
      ) : (
        <Nothing>There is no repository yet.</Nothing>
      )}
    </Part>
  );
}
