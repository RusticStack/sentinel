import type { Metadata } from "next";
import { Load } from "@/components/page/load";
import { Section } from "@/components/page/section";
import { TableSkeleton } from "@/components/table/skeleton";
import { AmountsForm } from "@/features/platform/amounts-form";
import { PlatformPage } from "@/features/platform/page";
import { Destinations, RunnerClasses } from "@/features/platform/setting-lists";
import { GROUP_ROWS } from "@/features/platform/settings";
import { settingsOf } from "@/server/settings";

export const metadata: Metadata = { title: "Servers and runners" };

export default function ServersPage() {
  return (
    <PlatformPage section="servers" title="Servers and runners" facts="Where code may come from, and what jobs of GitHub Actions may ask for." skeleton={<TableSkeleton label="Reading the settings" rows={6} columns={2} />}>
      <Lists />
    </PlatformPage>
  );
}

async function Lists() {
  return (
    <Load of={await settingsOf()} what="the settings">
      {(of) => (
        <>
          <Section title="Git servers" className="border-t">
            <p className="max-w-[72ch] px-(--gutter) pb-3 text-muted-foreground">Repositories may come from these besides GitHub, for every organization. The controller connects to them from its own network, so list only servers that everybody here may reach.</p>
            <Destinations entries={of.settings.source_destinations} />
          </Section>
          <Section title="Runners for GitHub Actions">
            <p className="max-w-[72ch] px-(--gutter) pb-3 text-muted-foreground">The labels a workflow can name to run on a worker here. Each organization decides for itself whether it uses them.</p>
            <RunnerClasses entries={of.settings.runners.classes} />
            <AmountsForm key={of.settings.runners.group_id} label="Runner group" action="Save group" rows={GROUP_ROWS} of={of} />
          </Section>
        </>
      )}
    </Load>
  );
}
