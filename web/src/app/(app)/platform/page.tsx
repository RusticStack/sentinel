import type { Metadata } from "next";
import type { PlatformStorage, PlatformTenants } from "@/api/administration";
import { Load } from "@/components/page/load";
import { TableSkeleton } from "@/components/table/skeleton";
import { buttonVariants } from "@/components/ui/button";
import { Link } from "@/components/ui/link";
import { CreateOrganization } from "@/features/organization/create";
import { Filling } from "@/features/platform/filling";
import { PlatformPage } from "@/features/platform/page";
import { TenantTable } from "@/features/platform/tenants";
import { platformHref } from "@/lib/places";
import { read, required } from "@/server/controller";

export const metadata: Metadata = { title: "Organizations" };

export default async function TenantsPage({ searchParams }: PageProps<"/platform">) {
  const { after } = await searchParams;
  return (
    <PlatformPage
      section=""
      title="Organizations"
      facts="Everybody's, personal spaces included. Being here gives you no access to their runs, logs or code."
      actions={<CreateOrganization size="sm" />}
      skeleton={<TableSkeleton label="Reading the organizations" rows={8} columns={3} />}
    >
      {() => Tenants({ from: typeof after === "string" && /^[a-z0-9-]{1,63}$/.test(after) ? after : null })}
    </PlatformPage>
  );
}

async function Tenants({ from }: { from: string | null }) {
  const [tenants, storage] = await Promise.all([read<PlatformTenants>(`/api/v1/admin/tenants?limit=100${from ? `&after=${from}` : ""}`).then(required), read<PlatformStorage>("/api/v1/admin/storage")]);
  const look = buttonVariants({ size: "sm" });
  return (
    <Load of={tenants} what="the organizations">
      {({ tenants: list, next }) => (
        <>
          {storage.ok ? <Filling storage={storage.value} now={Date.now()} /> : null}
          {list.length ? <TenantTable tenants={list} /> : <p className="border-t px-(--gutter) py-4 text-muted-foreground">There is none yet.</p>}
          {next || from ? (
            <nav aria-label="Pages of the list" className="flex gap-2 px-(--gutter) py-3">
              {from ? (
                <Link href={platformHref()} className={look}>
                  First organizations
                </Link>
              ) : null}
              {next ? (
                <Link href={platformHref("", { after: next })} className={look}>
                  More organizations
                </Link>
              ) : null}
            </nav>
          ) : null}
        </>
      )}
    </Load>
  );
}
