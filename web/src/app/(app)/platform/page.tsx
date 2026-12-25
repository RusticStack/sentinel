import type { Metadata, Route } from "next";
import type { PlatformTenants } from "@/api/administration";
import { CreateOrganization } from "@/features/organization/create";
import { SuspendOrResume } from "@/features/platform/tenants";
import { bytes } from "@/lib/format";
import { organizationHref, platformHref } from "@/lib/places";
import { read, required } from "@/server/controller";
import { Link } from "@/ui/link";
import { Load } from "@/ui/load";
import { Meter } from "@/ui/meter";
import { Nothing, Part } from "@/ui/page";
import { StateMark } from "@/ui/state";
import { Actions, Cell, Name, Row, Table } from "@/ui/table";

export const metadata: Metadata = { title: "Organizations" };

export default async function TenantsPage({ searchParams }: PageProps<"/platform">) {
  const { after } = await searchParams;
  const from = typeof after === "string" && /^[a-z0-9-]{1,63}$/.test(after) ? after : null;
  const tenants = await required(await read<PlatformTenants>(`/api/v1/admin/tenants?limit=50${from ? `&after=${from}` : ""}`));
  return (
    <>
      <Part title="Organizations" lead="Everybody's, personal spaces included. Being here gives you no access to their runs, logs or code.">
        <Load of={tenants} what="the organizations">
          {({ tenants: list, next }) => (
            <>
              {list.length ? (
                <Table caption="Organizations by name" columns={["Name", "State", { label: "Members", number: true }, "Storage", { label: "Actions", silent: true }]}>
                  {list.map(({ slug, kind, active, members, usage_bytes, quota_bytes, quota_set, state }) => (
                    <Row key={slug}>
                      <Name>
                        {active ? (
                          <Link href={organizationHref(slug)} className="break-all underline">
                            {slug}
                          </Link>
                        ) : (
                          <span className="break-all">{slug}</span>
                        )}
                        {kind === "personal" ? <span className="block text-small font-normal text-quiet">Personal space</span> : null}
                      </Name>
                      <Cell label="State">
                        <span className="inline-flex items-center gap-1.5">
                          <StateMark state={active ? "passed" : "canceled"} />
                          {active ? "Active" : "Suspended"}
                        </span>
                      </Cell>
                      <Cell label="Members" number>
                        {members}
                      </Cell>
                      <Cell label="Storage">
                        {quota_bytes ? (
                          <Meter
                            value={usage_bytes}
                            of={quota_bytes}
                            label={`${bytes(usage_bytes)} of ${bytes(quota_bytes)}${quota_set ? "" : " (the usual quota)"}${state === "hard" ? ": full" : state === "soft" ? ": nearly full" : ""}`}
                            tone={state === "hard" ? "text-fail" : state === "soft" ? "text-warn" : "text-ink"}
                          />
                        ) : (
                          `${bytes(usage_bytes)}, no limit`
                        )}
                      </Cell>
                      <Actions>
                        {active ? (
                          <Link href={`${organizationHref(slug, "storage")}#limits-of-${slug}` as Route} className="control hover:bg-surface">
                            Limits<span className="sr-only"> of {slug}</span>
                          </Link>
                        ) : null}
                        <SuspendOrResume slug={slug} active={active} />
                      </Actions>
                    </Row>
                  ))}
                </Table>
              ) : (
                <Nothing>There is none yet.</Nothing>
              )}
              {next || from ? (
                <p className="mt-4 flex gap-4">
                  {from ? (
                    <Link href={platformHref()} className="underline">
                      First organizations
                    </Link>
                  ) : null}
                  {next ? (
                    <Link href={platformHref("", { after: next })} className="underline">
                      More organizations
                    </Link>
                  ) : null}
                </p>
              ) : null}
            </>
          )}
        </Load>
      </Part>
      <Part title="Create an organization" lead="It starts without members. Add its first administrator on the page you come to next.">
        <CreateOrganization platform />
      </Part>
    </>
  );
}
