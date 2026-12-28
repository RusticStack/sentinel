import type { ReactNode } from "react";
import { WithPanel, WithRail } from "@/components/page/layouts";
import { Problem } from "@/components/page/load";
import { PageHead } from "@/components/page/page-head";
import { Fact, Facts, Section } from "@/components/page/section";
import { DataTable } from "@/components/table/data-table";
import { TableSkeleton } from "@/components/table/skeleton";
import { Empty } from "@/components/ui/empty";
import { ExampleForm, ExampleWizard } from "./form";

const ROWS = [
  { name: "NPM_TOKEN", scope: "acme", version: 4 },
  { name: "DEPLOY_KEY_FOR_THE_EUROPEAN_PRODUCTION_CLUSTER_OF_THE_STOREFRONT", scope: "acme/storefront-web", version: 12 },
];

function Panel({ of, children }: { of: string; children: ReactNode }) {
  return (
    <section>
      <h2 className="mb-2 text-xs text-faint">{of}</h2>
      <div className="overflow-hidden rounded-lg border [--sticky-top:0px]">{children}</div>
    </section>
  );
}

const Table = () => (
  <DataTable
    label="Secrets"
    columns={[
      { head: "Name", width: "md:w-1/2", cell: ({ name }) => <span className="block truncate font-mono text-xs" title={name}>{name}</span> },
      { head: "Scope", cell: ({ scope }) => scope },
      { head: "Version", align: "end", width: "w-24", phone: "side", cell: ({ version }) => version },
    ]}
    groups={[{ key: "all", rows: ROWS }]}
    rowKey={({ name }) => name}
  />
);

/** The templates with what goes into them, for building them. */
export default function PageKit() {
  return (
    <>
      <h1 className="text-xl">Pages and forms</h1>
      <Panel of="Table page">
        <PageHead title="Secrets" facts="2 secrets. A secret is written once and never shown again." />
        <Table />
      </Panel>
      <Panel of="Settings form with facts">
        <PageHead title="41 of 50 GiB used" />
        <WithRail
          rail={
            <>
              <Section title="Used">
                <Facts>
                  <Fact label="Artifacts">31.4 GiB</Fact>
                  <Fact label="Logs">9.8 GiB</Fact>
                </Facts>
              </Section>
              <Section title="Largest">
                <Problem what="the largest objects" fault={{ status: 503, code: "unavailable", message: "the controller did not answer" }} />
              </Section>
            </>
          }
        >
          <Section title="Limits" aside="Saved 3 days ago">
            <ExampleForm />
          </Section>
        </WithRail>
      </Panel>
      <Panel of="List with a side panel">
        <PageHead title="Queue" />
        <WithPanel panel={<Section title="NPM_TOKEN">{null}</Section>}>
          <Table />
        </WithPanel>
      </Panel>
      <Panel of="Wizard">
        <ExampleWizard />
      </Panel>
      <Panel of="Being read">
        <PageHead title="Secrets" />
        <TableSkeleton label="Reading the secrets" rows={3} columns={3} />
      </Panel>
      <Panel of="Nothing there">
        <PageHead title="Secrets" />
        <Empty className="border-t" title="No secrets yet">
          A secret is written once and never shown again; name the jobs that may read it.
        </Empty>
      </Panel>
    </>
  );
}
