import type { Metadata } from "next";
import type { AdmissionPolicy } from "@/api/administration";
import { Load } from "@/components/page/load";
import { Section } from "@/components/page/section";
import { TableSkeleton } from "@/components/table/skeleton";
import { PolicyForm } from "@/features/platform/admission";
import { PlatformPage } from "@/features/platform/page";
import { JoiningDomains } from "@/features/platform/setting-lists";
import { read, required } from "@/server/controller";
import { settingsOf } from "@/server/settings";

export const metadata: Metadata = { title: "Registration" };

export default function RegistrationPage() {
  return (
    <PlatformPage section="registration" title="Registration" facts="Who gets in, and what they may set up by themselves." skeleton={<TableSkeleton label="Reading the registration policy" rows={6} columns={2} />}>
      {() => Policy()}
    </PlatformPage>
  );
}

async function Policy() {
  const [policy, settings] = await Promise.all([read<AdmissionPolicy>("/api/v1/admin/policy").then(required), settingsOf()]);
  return (
    <>
      <Load of={policy} what="the registration policy">
        {(value) => <PolicyForm key={JSON.stringify(value)} policy={value} />}
      </Load>
      <Section title="Email domains that join by themselves" className="border-t">
        <p className="max-w-[72ch] px-(--gutter) pb-3 text-muted-foreground">Whoever confirms an address at one of them becomes a reader of its organization at the next sign-in. Nothing proves that a domain is yours: enter only those whose every mailbox you trust.</p>
        <Load of={settings} what="the domains">
          {({ settings: { auto_join } }) => <JoiningDomains entries={auto_join} />}
        </Load>
      </Section>
    </>
  );
}
