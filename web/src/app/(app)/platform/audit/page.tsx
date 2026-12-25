import type { Metadata } from "next";
import type { PlatformAudit } from "@/api/administration";
import { beforeOf, Pager } from "@/features/audit/pager";
import { shortId, utc, words } from "@/lib/format";
import { platformHref } from "@/lib/places";
import { read, required } from "@/server/controller";
import { Load } from "@/ui/load";
import { Nothing, Part } from "@/ui/page";
import { Cell, Name, Row, Table } from "@/ui/table";

export const metadata: Metadata = { title: "Audit" };

export default async function AuditPage({ searchParams }: PageProps<"/platform/audit">) {
  const from = beforeOf((await searchParams).before);
  const audit = await required(await read<PlatformAudit>(`/api/v1/admin/audit?limit=50${from ? `&before=${from}` : ""}`));
  return (
    <Part title="Audit" lead="Sign-ins, and every change to accounts, access, credentials and the platform. Nothing here can be changed or removed.">
      <Load of={audit} what="the audit">
        {({ events, next }) => (
          <>
            {events.length ? (
              <Table caption="Audit, newest first" columns={["What", "By", "About", "Details", "When"]}>
                {events.map(({ seq, at_ms, event, actor, subject, host_local, detail }) => (
                  <Row key={seq}>
                    <Name>
                      <span className="font-normal">{sentenceCase(event)}</span>
                    </Name>
                    <Cell label="By">{host_local ? "Controller's machine" : actor ? <Account id={actor} /> : "Nobody signed in"}</Cell>
                    <Cell label="About">{subject ? <Account id={subject} /> : NOBODY}</Cell>
                    <Cell label="Details">
                      <span className="break-words">{detail ?? NOBODY}</span>
                    </Cell>
                    <Cell label="When">
                      <time dateTime={new Date(at_ms).toISOString()}>{utc(at_ms)}</time>
                    </Cell>
                  </Row>
                ))}
              </Table>
            ) : (
              <Nothing>{from ? "Nothing older is recorded." : "Nothing is recorded yet."}</Nothing>
            )}
            {events.length ? <Pager newest={from ? platformHref("audit") : null} older={next ? platformHref("audit", { before: String(next) }) : null} /> : null}
          </>
        )}
      </Load>
    </Part>
  );
}

const NOBODY = "—";
const sentenceCase = (event: string) => {
  const text = words(event).replaceAll("-", " ");
  return text.charAt(0).toUpperCase() + text.slice(1);
};
const Account = ({ id }: { id: string }) => (
  <code title={id} className="font-mono text-small">
    {shortId(id)}
  </code>
);
