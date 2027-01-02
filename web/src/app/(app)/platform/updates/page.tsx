import type { Metadata } from "next";
import type { Updates } from "@/api/administration";
import { Load } from "@/components/page/load";
import { Section } from "@/components/page/section";
import { Refresh } from "@/components/shell/changes";
import { TableSkeleton } from "@/components/table/skeleton";
import { PlatformPage } from "@/features/platform/page";
import { UpdateModeForm } from "@/features/platform/update-mode";
import { UpdateNow } from "@/features/platform/update-now";
import { UpdateWorkers } from "@/features/platform/update-workers";
import { read, required } from "@/server/controller";

export const metadata: Metadata = { title: "Updates" };

export default function UpdatesPage() {
  return (
    <PlatformPage section="updates" title="Updates" facts="Which Sentinel runs here, and when a newer one is installed. Running jobs go on meanwhile." skeleton={<TableSkeleton label="Reading the updates" rows={3} columns={2} />}>
      {() => Everything()}
    </PlatformPage>
  );
}

async function Everything() {
  const at = Date.now();
  const updates = await read<Updates>("/api/v1/admin/updates").then(required);
  return (
    <>
      <Refresh on={["workers"]} at={at} />
      <Load of={updates} what="the updates">
        {(of) => (
          <>
            <Section title="Controller" className="border-t">
              <UpdateNow of={of} />
            </Section>
            <Section title="New releases">
              <UpdateModeForm key={`${of.mode} ${of.from_hour} ${of.to_hour}`} of={of} />
            </Section>
            <Section title="Workers">
              <UpdateWorkers of={of} />
            </Section>
          </>
        )}
      </Load>
    </>
  );
}
