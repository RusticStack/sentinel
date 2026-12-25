import type { Metadata } from "next";
import type { Applications } from "@/api/administration";
import { Decide } from "@/features/platform/applications";
import { shortId } from "@/lib/format";
import { platformHref } from "@/lib/places";
import { read, required } from "@/server/controller";
import { Link } from "@/ui/link";
import { Load } from "@/ui/load";
import { Nothing, Part } from "@/ui/page";
import { Actions, Cell, Name, Row, Table } from "@/ui/table";
import { Ago } from "@/ui/time";

export const metadata: Metadata = { title: "Applications" };

const LIMIT = 100;

export default async function ApplicationsPage() {
  const applications = await required(await read<Applications>(`/api/v1/admin/registrations?limit=${LIMIT}`));
  return (
    <Part title="Applications" lead="People who registered and wait for your approval, the longest first. An approved account can sign in, but belongs to no organization yet.">
      <Load of={applications} what="the applications">
        {({ pending }) =>
          pending.length ? (
            <>
              <Table caption="Applications, oldest first" columns={["Name", "Email address", "Applied", { label: "Actions", silent: true }]}>
                {pending.map(({ user, display_name, email, email_verified, applied_ms }) => (
                  <Row key={user}>
                    <Name>
                      <span className="break-words">{display_name}</span>
                      <span className="block font-mono text-small font-normal text-quiet">{shortId(user)}</span>
                    </Name>
                    <Cell label="Email address">
                      {email ? (
                        <>
                          <span className="break-all">{email}</span>
                          <span className={`block text-small ${email_verified ? "text-quiet" : "text-warn"}`}>{email_verified ? "Confirmed" : "Not confirmed: anybody could have typed it"}</span>
                        </>
                      ) : (
                        "None"
                      )}
                    </Cell>
                    <Cell label="Applied">
                      <Ago ms={applied_ms} />
                    </Cell>
                    <Actions>
                      <Decide user={user} name={display_name} />
                    </Actions>
                  </Row>
                ))}
              </Table>
              {pending.length === LIMIT ? <p className="mt-3 text-quiet">Only the first {LIMIT} are shown. The next follow as you decide.</p> : null}
            </>
          ) : (
            <Nothing>
              Nobody is waiting. Whether people can apply is set under{" "}
              <Link href={platformHref("registration")} className="underline">
                Registration
              </Link>
              .
            </Nothing>
          )
        }
      </Load>
    </Part>
  );
}
