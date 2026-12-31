import type { Metadata } from "next";
import type { Windows } from "@/api/administration";
import { Load } from "@/components/page/load";
import { Section } from "@/components/page/section";
import { TableSkeleton } from "@/components/table/skeleton";
import { PlatformPage } from "@/features/platform/page";
import { WindowsImages } from "@/features/platform/windows-images";
import { WindowsKey } from "@/features/platform/windows-key";
import { read, required } from "@/server/controller";

export const metadata: Metadata = { title: "Windows" };

export default function WindowsPage() {
  return (
    <PlatformPage section="windows" title="Windows" facts="The licence of the machines that run Windows jobs." skeleton={<TableSkeleton label="Reading the product key" rows={1} columns={2} />}>
      {() => Key()}
    </PlatformPage>
  );
}

async function Key() {
  const windows = await read<Windows>("/api/v1/admin/windows").then(required);
  const now = Date.now();
  return (
    <Load of={windows} what="the product key">
      {({ editions, key, images }) => (
        <>
          <Section title="Product key" className="border-t">
            <p className="max-w-[72ch] px-(--gutter) pb-3 text-muted-foreground">Storing it activates nothing. It goes to a worker only when you activate the image there.</p>
            <WindowsKey editions={editions} held={key} />
          </Section>
          <Section title="Images" className="border-t">
            <WindowsImages images={images} held={key} now={now} />
          </Section>
        </>
      )}
    </Load>
  );
}
