"use client";
import { lazy, type SubmitEvent, Suspense, useState } from "react";
import type { Invitation } from "@/api/administration";
import { utc } from "@/lib/format";
import { Button } from "@/ui/button";
import { Field } from "@/ui/field";
import { useProblems } from "@/ui/problems";
import { Choices, Form } from "@/ui/form-parts";
import { ShowOnce } from "@/ui/show-once";
import { StateMark } from "@/ui/state";
import { Actions, Cell, Name, Row, Table } from "@/ui/table";
import { toast } from "@/ui/toast";
import { why } from "@/ui/use-change";
import { useAccessChange } from "./reason";
import { ROLES, roleName } from "./words";

const Confirm = lazy(() => import("@/ui/confirm"));
const DAY_SECS = 86_400;
const pathOf = (slug: string) => `/api/v1/tenants/${encodeURIComponent(slug)}/invitations`;

export function Invite({ slug }: { slug: string }) {
  const { busy, send } = useAccessChange();
  const { form, problems, show } = useProblems<"email">();
  const [link, setLink] = useState<{ email: string; url: string } | null>(null);

  async function submit(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    const target = event.currentTarget;
    const data = new FormData(target);
    const email = String(data.get("email")).trim();
    if (!show(/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ? {} : { email: email ? "This is not an email address." : "Enter an email address." })) return;
    const result = await send<{ delivery: "email" | "link"; token?: string }>("invite", pathOf(slug), {
      body: { email, role: data.get("role"), expires_in_secs: Number(data.get("days")) * DAY_SECS },
    });
    if (!result.ok) return show({ form: why(result.error) });
    const { delivery, token } = result.value;
    if (delivery === "link" && token) setLink({ email, url: `${location.origin}/invitations/accept#token=${token}` });
    else toast("done", `The invitation is on its way to ${email}.`);
    target.reset();
  }

  return (
    <>
      <Form ref={form} label="Invite somebody" onSubmit={submit} error={problems.form}>
        <div className="grid max-w-xl gap-4 sm:grid-cols-[minmax(0,1fr)_10rem]">
          <Field label="Email address" error={problems.email}>
            {(wiring) => <input {...wiring} name="email" type="email" autoComplete="off" autoCapitalize="none" spellCheck={false} className="field" />}
          </Field>
          <Field label="Works for">
            {(wiring) => (
              <select {...wiring} name="days" defaultValue="7" className="field">
                <option value="1">1 day</option>
                <option value="7">7 days</option>
                <option value="30">30 days</option>
              </select>
            )}
          </Field>
        </div>
        <Choices legend="Role" name="role" options={ROLES} chosen="reader" />
        <Button type="submit" look="primary" busy={busy === "invite"}>
          {busy === "invite" ? "Inviting…" : "Invite"}
        </Button>
      </Form>
      {link ? (
        <ShowOnce
          title={`Send this link to ${link.email}`}
          lead="This controller does not send email, so you have to. The link is shown only now, and works only for the account that confirms this address."
          secrets={[link.url]}
          file="sentinel-invitation.txt"
          onDone={() => setLink(null)}
        />
      ) : null}
    </>
  );
}

const LOOK: Record<Invitation["state"], { mark: string; text: string }> = {
  pending: { mark: "queued", text: "Not used yet" },
  redeemed: { mark: "passed", text: "Accepted" },
  revoked: { mark: "canceled", text: "Withdrawn" },
  expired: { mark: "skipped", text: "Expired" },
};

export function InvitationTable({ slug, invitations }: { slug: string; invitations: Invitation[] }) {
  const { send } = useAccessChange();
  const [ending, setEnding] = useState<Invitation | null>(null);
  return (
    <>
      <Table caption={`Invitations to ${slug}`} columns={["Invited", "Role", "State", "Expires", { label: "Actions", silent: true }]}>
        {invitations.map((invitation) => {
          const who = invitation.email ?? "Anybody with the link";
          const { mark, text } = LOOK[invitation.state];
          return (
            <Row key={invitation.id}>
              <Name>
                <span className="break-all">{who}</span>
              </Name>
              <Cell label="Role">{roleName(invitation.role)}</Cell>
              <Cell label="State">
                <span className="inline-flex items-center gap-1.5">
                  <StateMark state={mark} />
                  {text}
                </span>
              </Cell>
              <Cell label="Expires">
                <time dateTime={new Date(invitation.expires_ms).toISOString()}>{utc(invitation.expires_ms)}</time>
              </Cell>
              <Actions>
                {invitation.state === "pending" ? (
                  <Button onClick={() => setEnding(invitation)}>
                    Withdraw<span className="sr-only"> the invitation of {who}</span>
                  </Button>
                ) : null}
              </Actions>
            </Row>
          );
        })}
      </Table>
      <Suspense fallback={null}>
        {ending ? (
          <Confirm
            title={`Withdraw the invitation of ${ending.email ?? "anybody with the link"}?`}
            action="Withdraw"
            onConfirm={async () => {
              const result = await send("withdraw", `${pathOf(slug)}/${ending.id}`, { method: "DELETE" }, "The invitation no longer works.");
              return result.ok ? null : why(result.error);
            }}
            onClose={() => setEnding(null)}
          >
            <p>The link stops working at once. You can invite the same person again.</p>
          </Confirm>
        ) : null}
      </Suspense>
    </>
  );
}
