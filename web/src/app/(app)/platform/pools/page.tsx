import type { Metadata } from "next";
import type { Pools } from "@/api/administration";
import { Load } from "@/components/page/load";
import { Section } from "@/components/page/section";
import { TableSkeleton } from "@/components/table/skeleton";
import { Empty } from "@/components/ui/empty";
import { PlatformPage } from "@/features/platform/page";
import { PlacementForm } from "@/features/platform/placement";
import { CreatePool, PoolTable } from "@/features/platform/pools";
import { read, required } from "@/server/controller";
import { settingsOf } from "@/server/settings";

export const metadata: Metadata = { title: "Pools" };

export default function PoolsPage() {
  return (
    <PlatformPage section="pools" title="Pools" facts="A pool is a group of workers. It decides whose jobs they run, and so whose code and secrets reach them." actions={<CreatePool small />} skeleton={<TableSkeleton label="Reading the pools" rows={4} columns={3} />}>
      {() => List()}
    </PlatformPage>
  );
}

async function List() {
  const [pools, settings] = await Promise.all([read<Pools>("/api/v1/admin/pools").then(required), settingsOf()]);
  return (
    <>
      <Load of={pools} what="the pools">
        {({ pools: list }) =>
          list.length ? (
            <PoolTable pools={list} />
          ) : (
            <Empty title="There is no pool yet" className="border-t" action={<CreatePool />}>
              The first worker makes one by itself. Create your own to keep the machines of organizations apart.
            </Empty>
          )
        }
      </Load>
      <Section title="Placement" className="border-t-0!">
        <Load of={settings} what="how jobs are placed">
          {({ settings: { placement_order } }) => <PlacementForm key={placement_order} order={placement_order} />}
        </Load>
      </Section>
    </>
  );
}
