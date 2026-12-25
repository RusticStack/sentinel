import type { Metadata } from "next";
import { Suspense } from "react";
import type { Backups, PlatformStorage } from "@/api/administration";
import { BackUpNow } from "@/features/platform/backups";
import { days } from "@/lib/amounts";
import { bytes, count, duration, NONE, utc } from "@/lib/format";
import { platformHref } from "@/lib/places";
import { read, required } from "@/server/controller";
import { Callout } from "@/ui/callout";
import { Link } from "@/ui/link";
import { Load, sentence, Skeleton } from "@/ui/load";
import { Meter } from "@/ui/meter";
import { Fact, Facts, Nothing, Part } from "@/ui/page";
import { Cell, Name, Row, Table } from "@/ui/table";
import { Ago } from "@/ui/time";

export const metadata: Metadata = { title: "Storage and backups" };

export default async function PlatformStoragePage() {
  const storage = await required(await read<PlatformStorage>("/api/v1/admin/storage"));
  return (
    <>
      <Part title="Disk of the controller">
        <Load of={storage} what="the controller's disk">
          {(value) => <Disk {...value} />}
        </Load>
      </Part>
      <Part title="Backups">
        <Suspense fallback={<Skeleton className="h-40" label="Reading the backups" />}>
          <BackupList />
        </Suspense>
      </Part>
    </>
  );
}

function Disk({ filesystem_bytes, free_bytes, metadata_bytes, admission_open, watermarks, stored_bytes, removed, quota_bytes, tenant_quota_bytes, personal_quota_bytes, soft_percent, hard_percent, log_retention_ms, artifact_retention_ms, run_artifact_bytes }: PlatformStorage) {
  const limit = (size: number) => (size ? bytes(size) : "No limit");
  return (
    <div className="space-y-6">
      {admission_open === false ? (
        <Callout tone="warn" title="The disk is nearly full, so nothing new starts.">
          {`New artifacts, uploads and jobs wait until ${watermarks ? `more than ${bytes(watermarks.high_watermark_bytes)} are free` : "there is room"}. Free some space, or make retention shorter.`}
        </Callout>
      ) : null}
      {filesystem_bytes !== null && free_bytes !== null ? (
        <Meter value={filesystem_bytes - free_bytes} of={filesystem_bytes} label={`${bytes(free_bytes)} free of ${bytes(filesystem_bytes)}`} tone={admission_open === false ? "text-fail" : "text-ink"} />
      ) : (
        <p className="text-warn">How much is free could not be measured.</p>
      )}
      <Facts>
        <Fact label="Stored by organizations">{bytes(stored_bytes)}</Fact>
        <Fact label="Database">{bytes(metadata_bytes)}</Fact>
        {watermarks ? (
          <>
            <Fact label="New work stops below">{bytes(watermarks.low_watermark_bytes)} free</Fact>
            <Fact label="Logs are refused below">{bytes(watermarks.log_floor_bytes)} free</Fact>
          </>
        ) : null}
        <Fact label="Deleted since the controller started">
          {count(removed.artifacts, "artifact")}, {count(removed.logs, "log")}, {bytes(removed.bytes)}
        </Fact>
      </Facts>
      <div>
        <h3 className="font-semibold">What everybody gets</h3>
        <p className="mt-1 mb-3 max-w-prose text-quiet">
          Set in the controller's configuration. One{" "}
          <Link href={platformHref()} className="underline">
            organization
          </Link>{" "}
          can be given other limits.
        </p>
        <Facts>
          <Fact label="All organizations together">{limit(quota_bytes)}</Fact>
          <Fact label="An organization">{limit(tenant_quota_bytes)}</Fact>
          <Fact label="A personal space">{limit(personal_quota_bytes)}</Fact>
          <Fact label="Artifacts of one run">{limit(run_artifact_bytes)}</Fact>
          <Fact label="Warned and refused at">
            {soft_percent}% and {hard_percent}%
          </Fact>
          <Fact label="Logs are kept">{days(log_retention_ms)}</Fact>
          <Fact label="Artifacts are kept">at most {days(artifact_retention_ms)}</Fact>
        </Facts>
      </div>
    </div>
  );
}

async function BackupList() {
  const backups = await required(await read<Backups>("/api/v1/admin/backups"));
  return (
    <Load of={backups} what="the backups">
      {({ configured, scheduler, backups: list }) =>
        !configured || !scheduler ? (
          <Nothing>The controller makes no backups. Set a directory on another disk as dir under [backup] in its configuration, and restart it.</Nothing>
        ) : (
          <div className="space-y-4">
            {scheduler.last_failure ? (
              <Callout tone="warn" title="The last backup failed.">
                <p>
                  {sentence(scheduler.last_failure)} {scheduler.last_failure_ms ? <Ago ms={scheduler.last_failure_ms} /> : null}
                </p>
              </Callout>
            ) : null}
            <Facts>
              <Fact label="Every">{duration(scheduler.interval_secs * 1000)}</Fact>
              <Fact label="Kept">the newest {scheduler.keep}</Fact>
              <Fact label="In">
                <code className="font-mono text-small break-all">{scheduler.target}</code>
              </Fact>
              <Fact label="Last one that worked">{scheduler.last_success_ms ? <Ago ms={scheduler.last_success_ms} /> : "None yet"}</Fact>
            </Facts>
            <BackUpNow running={scheduler.running} />
            {list.length ? (
              <Table caption="Backups, newest first" columns={["Made", "Version", { label: "Database", number: true }, { label: "Objects", number: true }, { label: "Took", number: true }]}>
                {list.map(({ id, started_ms, version, metadata_bytes, objects, took_ms }) => (
                  <Row key={id}>
                    <Name>
                      <time dateTime={new Date(started_ms).toISOString()}>{utc(started_ms)}</time>
                      <span className="block font-mono text-small font-normal break-all text-quiet">{id}</span>
                    </Name>
                    <Cell label="Version">{version ?? NONE}</Cell>
                    <Cell label="Database" number>
                      {bytes(metadata_bytes)}
                    </Cell>
                    <Cell label="Objects" number>
                      {objects.toLocaleString("en")}
                    </Cell>
                    <Cell label="Took" number>
                      {duration(took_ms)}
                    </Cell>
                  </Row>
                ))}
              </Table>
            ) : null}
            <p className="max-w-prose text-quiet">The controller's master key is never in a backup. Without it, secrets in a restored one cannot be read: keep master.key somewhere else.</p>
          </div>
        )
      }
    </Load>
  );
}
