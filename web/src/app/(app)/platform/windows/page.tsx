import type { Metadata } from "next";
import type { Windows } from "@/api/administration";
import { Load } from "@/components/page/load";
import { Section } from "@/components/page/section";
import { TableSkeleton } from "@/components/table/skeleton";
import { PlatformPage } from "@/features/platform/page";
import { WindowsKey } from "@/features/platform/windows-key";
import { read, required } from "@/server/controller";

export const metadata: Metadata = { title: "Windows" };

export default function WindowsPage() {
  return (
    <PlatformPage section="windows" title="Windows" facts="The licence of the machines that will run Windows jobs." skeleton={<TableSkeleton label="Reading the product key" rows={1} columns={2} />}>
      {() => Key()}
    </PlatformPage>
  );
}

async function Key() {
  return (
    <Load of={await read<Windows>("/api/v1/admin/windows").then(required)} what="the product key">
      {({ editions, key }) => (
        <Section title="Product key" className="border-t">
          <p className="max-w-[72ch] px-(--gutter) pb-3 text-muted-foreground">Workers do not run Windows jobs yet, so nothing uses the key so far. Storing it activates nothing.</p>
          <WindowsKey editions={editions} held={key} />
        </Section>
      )}
    </Load>
  );
}
