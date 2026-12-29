import type { Metadata } from "next";
import type { ReactNode } from "react";
import type { Backups, PastBackups, PlatformStorage, StorageOfRepositories, StorageUsers } from "@/api/administration";
import { WithRail } from "@/components/page/layouts";
import { Load, sentence } from "@/components/page/load";
import { Fact, Facts, Section } from "@/components/page/section";
import { type Column, DataTable } from "@/components/table/data-table";
import { TableSkeleton } from "@/components/table/skeleton";
import { Ago } from "@/components/time/elapsed";
import { buttonVariants } from "@/components/ui/button";
import { TriangleAlertIcon } from "@/components/ui/icons";
import { AmountsForm } from "@/features/platform/amounts-form";
import { BackUpNow } from "@/features/platform/backups";
import { Filling, fillsLater } from "@/features/platform/filling";
import { PlatformPage } from "@/features/platform/page";
import { BACKUP_ROWS, STORAGE_ROWS } from "@/features/platform/settings";
import { Link } from "@/components/ui/link";
import { CleanUp } from "@/features/storage/clean-up";
import { UsersLegend, UsersTable } from "@/features/storage/users";
import { Waiting } from "@/features/storage/waiting";
import { bytes, count, duration } from "@/lib/format";
import { platformHref } from "@/lib/places";
import { read, required } from "@/server/controller";
import { settingsOf } from "@/server/settings";
import { Soon } from "@/server/soon";

export const metadata: Metadata = { title: "Storage and backups" };

export default async function PlatformStoragePage({ searchParams }: PageProps<"/platform/storage">) {
  const { organization } = await searchParams;
  if (typeof organization === "string" && organization) {
    return (
      <PlatformPage
        section="storage"
        title={`Storage of ${organization}`}
        facts="What its repositories take on the controller, the largest first."
        actions={
          <Link href={platformHref("storage")} className={buttonVariants({ size: "sm" })}>
            All organizations
          </Link>
        }
        skeleton={<TableSkeleton label="Reading the repositories" rows={6} columns={5} />}
      >
        {() => Repositories({ slug: organization })}
      </PlatformPage>
    );
  }
  return (
    <PlatformPage section="storage" title="Storage and backups" skeleton={<TableSkeleton label="Reading the disk and the backups" rows={8} columns={2} />}>
      {() => Everything()}
    </PlatformPage>
  );
}

async function Repositories({ slug }: { slug: string }) {
  const found = await read<StorageOfRepositories>(`/api/v1/admin/storage/usage?tenant=${encodeURIComponent(slug)}`).then(required);
  return (
    <Load of={found} what={`the storage of ${slug}`}>
      {({ repos, cleanups }) =>
        repos.length ? (
          <>
            <UsersTable label={`Repositories of ${slug} by what they take`} of="repositories" users={repos.map(({ shared_cache, ...repo }) => ({ ...repo, shared: shared_cache }))} />
            <p className="px-(--gutter) py-4 text-muted-foreground">Artifacts are counted as the quota of a repository counts them: one of the class release twice, and what two repositories share for both.</p>
            <Section title="Clean up" className="border-t">
              <CleanUp slug={slug} path={`/api/v1/admin/tenants/${encodeURIComponent(slug)}/storage/cleanups`} platform repositories={repos.map(({ name }) => name)} cleanups={cleanups} />
            </Section>
          </>
        ) : (
          <p className="border-t px-(--gutter) py-5 text-muted-foreground">It has no repository.</p>
        )
      }
    </Load>
  );
}

async function Users() {
  const found = await read<StorageUsers>("/api/v1/admin/storage/usage").then(required);
  return (
    <Section title="What takes the space" aside={<UsersLegend />}>
      <Load of={found} what="what takes the space">
        {({ tenants, more }) =>
          tenants.length ? (
            <>
              <UsersTable label="Organizations by what they take" of="organizations" users={tenants.map(({ slug, logs, artifacts, uploads, shared_cache }) => ({ name: slug, logs, artifacts: artifacts + uploads, shared: shared_cache }))} />
              {more ? <p className="px-(--gutter) py-3 text-muted-foreground">And {count(more, "smaller one")}.</p> : null}
            </>
          ) : (
            <p className="px-(--gutter) pb-5 text-muted-foreground">No organization stores anything yet.</p>
          )
        }
      </Load>
    </Section>
  );
}

async function Everything() {
  const [storage, settings] = await Promise.all([read<PlatformStorage>("/api/v1/admin/storage").then(required), settingsOf()]);
  const now = Date.now();
  return (
    <>
      <Load of={storage} what="the controller's disk">
        {(value) => (
          <>
            <Filling storage={value} now={now} here />
            <Disk {...value} later={fillsLater(value, now)} />
          </>
        )}
      </Load>
      <WithRail
        rail={
          storage.ok ? (
            <Section title="On the disk">
              <Facts>
                <Fact label="Artifacts">{bytes(storage.value.classes.artifacts + storage.value.classes.uploads)}</Fact>
                <Fact label="Logs">{bytes(storage.value.classes.logs)}</Fact>
                <Fact label="Shared cache">{bytes(storage.value.classes.remote_cache)}</Fact>
                <Fact label="Database">{bytes(storage.value.metadata_bytes)}</Fact>
                {storage.value.backups ? (
                  <Fact label="Backups">
                    {storage.value.backups.bytes === null ? "measured with the next one" : bytes(storage.value.backups.bytes)}
                    {storage.value.backups.same_disk === null ? "" : storage.value.backups.same_disk ? ", on the same disk" : ", on another disk"}
                  </Fact>
                ) : null}
                {storage.value.watermarks ? <Fact label="Logs are refused below">{bytes(storage.value.watermarks.log_floor_bytes)} free</Fact> : null}
                <Fact label="Deleted since the start">
                  {count(storage.value.removed.artifacts, "artifact")}, {count(storage.value.removed.logs, "log")}, {bytes(storage.value.removed.bytes)}
                </Fact>
              </Facts>
            </Section>
          ) : null
        }
      >
        <Soon fallback={<TableSkeleton label="Reading what takes the space" rows={4} columns={5} />}>{() => Users()}</Soon>
        <Soon fallback={<TableSkeleton label="Reading the backups" rows={4} columns={4} />}>{() => BackupList()}</Soon>
        <Section title="Limits for everybody" className="border-t">
          <Load of={settings} what="the limits">
            {(of) => (
              <>
                <Waiting path="/api/v1/admin/storage/shorter" subject="everybody" above="Sentinel's own default" waiting={of.waiting} />
                <AmountsForm label="Limits for everybody" action="Save limits" rows={STORAGE_ROWS} of={of} />
              </>
            )}
          </Load>
        </Section>
      </WithRail>
    </>
  );
}

function Disk({ filesystem_bytes, free_bytes, metadata_bytes, admission_open, watermarks, stored_bytes, classes, backups, later }: PlatformStorage & { later: string }) {
  if (filesystem_bytes === null || free_bytes === null) {
    return (
      <Warning>
        <p>How much of the disk is free could not be measured.</p>
      </Warning>
    );
  }
  const closed = admission_open === false;
  const share = (n: number) => `${Math.min(100, Math.max(0, (100 * n) / filesystem_bytes))}%`;
  const used = filesystem_bytes - free_bytes;
  const mine = Math.min(used, stored_bytes + metadata_bytes + classes.remote_cache + ((backups?.same_disk && backups.bytes) || 0));
  const used_percent = Math.floor((100 * used) / filesystem_bytes);
  return (
    <div className="border-t px-(--gutter) pt-4 pb-5">
      <p className="flex flex-wrap items-baseline gap-x-2">
        <span className="text-xl">{bytes(free_bytes)} free</span>
        <span className="text-muted-foreground">of {bytes(filesystem_bytes)}</span>
      </p>
      <div role="meter" aria-label="Disk of the controller" aria-valuemin={0} aria-valuemax={100} aria-valuenow={used_percent} aria-valuetext={`${bytes(used)} of ${bytes(filesystem_bytes)} used`} className="relative mt-3 flex h-2.5 gap-px bg-well outline outline-border">
        <span className={closed ? "bg-fail" : "bg-trace"} style={{ width: share(mine) }} />
        <span className={closed ? "bg-fail/60" : "bg-trace-dim"} style={{ width: share(used - mine) }} />
        {watermarks ? <span className="absolute -inset-y-1 w-px bg-foreground" style={{ left: share(filesystem_bytes - watermarks.low_watermark_bytes) }} /> : null}
      </div>
      <div className="mt-2.5 text-muted-foreground">
        {closed ? (
          <p className="flex items-start gap-2 text-foreground">
            <TriangleAlertIcon className="mt-0.5 size-4 shrink-0 text-fail" />
            <span>
              Nearly full, so nothing new starts: artifacts, uploads and jobs wait until {watermarks ? `more than ${bytes(watermarks.high_watermark_bytes)} are free` : "there is room"}. Free some space, or keep things for a shorter time.
            </span>
          </p>
        ) : (
          <p>
            {bytes(mine)} by Sentinel, {bytes(used - mine)} by anything else on that disk.{watermarks ? ` Below ${bytes(watermarks.low_watermark_bytes)} free, nothing new starts.` : ""}
            {later}
          </p>
        )}
      </div>
    </div>
  );
}

const Warning = ({ children }: { children: ReactNode }) => (
  <div className="flex items-start gap-2.5 border-t bg-warn-tint px-(--gutter) py-3">
    <TriangleAlertIcon className="mt-0.5 size-4 shrink-0 text-warn" />
    <div className="max-w-[72ch]">{children}</div>
  </div>
);

type Backup = Backups["backups"][number];
const columns: Column<Backup>[] = [
  { head: "Made", width: "md:w-[28%]", cell: ({ id, started_ms, by_hand }) => <span title={id}><Ago ms={started_ms} />{by_hand ? <span className="text-muted-foreground">, by hand</span> : null}</span> },
  { head: "Database", cell: ({ metadata_bytes }) => <>{bytes(metadata_bytes)}<span className="md:sr-only"> database</span></> },
  { head: "Objects", cell: ({ objects }) => <>{objects.toLocaleString("en")}<span className="md:sr-only"> objects</span></> },
  { head: "Took", cell: ({ took_ms }) => <><span className="md:sr-only">took </span>{duration(took_ms)}</> },
  { head: "Version", priority: 2, phone: "off", cell: ({ version }) => version },
];

const Failed = ({ title, of }: { title: string; of: PastBackups }) =>
  of.last_failure ? (
    <Warning>
      <p className="font-medium">{title}</p>
      <p className="text-muted-foreground">
        {sentence(of.last_failure)} {of.last_failure_ms ? <Ago ms={of.last_failure_ms} /> : null}
      </p>
    </Warning>
  ) : null;

async function BackupList() {
  const [backups, settings] = await Promise.all([read<Backups>("/api/v1/admin/backups").then(required), settingsOf()]);
  if (!backups.ok || !backups.value.configured || !backups.value.scheduler) {
    return (
      <Section title="Backups">
        <Load of={backups} what="the backups">
          {() => (
            <Warning>
              <p className="font-medium">The controller makes no backups</p>
              <p className="text-muted-foreground">
                Set a directory on another disk as <code className="font-mono text-xs text-foreground">dir</code> under <code className="font-mono text-xs text-foreground">[backup]</code> in /etc/sentinel/server.toml, and restart sentinel-server. That line cannot be set here.
              </p>
            </Warning>
          )}
        </Load>
      </Section>
    );
  }
  const { scheduler, backups: list } = backups.value;
  const { schedule, by_hand } = scheduler;
  // What a restore would take: the newest that worked, whoever asked for it.
  const last = ((by_hand.last_success_ms ?? 0) > (schedule.last_success_ms ?? 0) ? by_hand : schedule).last_backup;
  const keys = [...new Set(list.filter(({ key_required }) => key_required).flatMap(({ key_ids }) => key_ids))];
  const damaged = last ? last.objects_corrupt + last.objects_missing : 0;
  return (
    <Section title="Backups" aside={<BackUpNow running={scheduler.running} />}>
      <div className="flex max-w-[72ch] flex-col gap-2 px-(--gutter) pb-4 text-muted-foreground">
        <p>
          {schedule.last_success_ms ? (
            <>
              The schedule's last one that worked: <span className="text-foreground"><Ago ms={schedule.last_success_ms} /></span>.
            </>
          ) : (
            "None of the schedule has worked since the controller started."
          )}{" "}
          {by_hand.last_success_ms ? (
            <>
              The last by hand: <span className="text-foreground"><Ago ms={by_hand.last_success_ms} /></span>.{" "}
            </>
          ) : null}
          They go to <code className="font-mono text-xs break-all text-foreground">{scheduler.target}</code>.
        </p>
        {keys.length ? <p>To restore one you need the master key{keys.length > 1 ? `s ${keys.join(", ")}` : ` ${keys[0]}`} as well, which is not in the backup. Keep a copy somewhere else.</p> : null}
      </div>
      <Failed title="The schedule's last backup failed" of={schedule} />
      <Failed title="The last backup by hand failed" of={by_hand} />
      {damaged ? (
        <Warning>
          <p className="font-medium">The last backup lacks {count(damaged, "object")}</p>
          <p className="text-muted-foreground">They were damaged or gone on the controller itself: artifacts that can no longer be downloaded.</p>
        </Warning>
      ) : null}
      {last?.target_open_to_others ? (
        <Warning>
          <p className="font-medium">Other accounts of that machine can read the backups</p>
          <p className="text-muted-foreground">Take away their access to the directory.</p>
        </Warning>
      ) : null}
      {list.length ? <DataTable label="Backups, newest first" columns={columns} groups={[{ key: "all", rows: list }]} rowKey={({ id }) => id} /> : null}
      <Load of={settings} what="how often backups are made">
        {(of) => (
          <div className="-mt-px">
            <AmountsForm label="Backups" action="Save schedule" rows={BACKUP_ROWS} of={of} />
          </div>
        )}
      </Load>
    </Section>
  );
}
