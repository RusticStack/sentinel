"use client";
import { lazy, type SubmitEvent, Suspense, useState } from "react";
import type { Member, Role } from "@/api/administration";
import { shortId } from "@/lib/format";
import { Button } from "@/ui/button";
import { Field } from "@/ui/field";
import { useProblems } from "@/ui/problems";
import { Choices, Form } from "@/ui/form-parts";
import { Actions, Cell, Name, Row, Table } from "@/ui/table";
import { why } from "@/ui/use-change";
import { useAccessChange } from "./reason";
import { ROLES, roleName } from "./words";

const Confirm = lazy(() => import("@/ui/confirm"));

export const memberName = (member: Member) => member.username || member.display_name;
const memberPath = (slug: string, user: string) => `/api/v1/tenants/${encodeURIComponent(slug)}/members/${user}`;

export function MemberTable({ slug, members, me }: { slug: string; members: Member[]; me: string | null }) {
  const { busy, send, press } = useAccessChange();
  const [removing, setRemoving] = useState<Member | null>(null);
  const [demoting, setDemoting] = useState<{ member: Member; role: Role } | null>(null);

  const setRole = (member: Member, role: Role) =>
    [memberPath(slug, member.user), { method: "PUT" as const, body: { role } }, `${memberName(member)} is now ${role === "admin" ? "an administrator" : role === "operator" ? "an operator" : "a reader"}.`] as const;

  return (
    <>
      <Table caption={`Members of ${slug}`} columns={["Member", "Kind", "Role", { label: "Actions", silent: true }]}>
        {members.map((member) => {
          const name = memberName(member);
          return (
            <Row key={member.user}>
              <Name>
                {name}
                {member.user === me ? <span className="font-normal text-quiet"> (you)</span> : null}
                <span className="block font-mono text-small font-normal text-quiet">{shortId(member.user)}</span>
              </Name>
              <Cell label="Kind">
                {member.kind === "service" ? "Service account" : "Person"}
                {member.source === "github" ? ", from GitHub" : ""}
                {member.active ? null : <span className="block text-warn">Suspended</span>}
              </Cell>
              <Cell label="Role">
                {member.source === "github" ? (
                  roleName(member.role)
                ) : (
                  <RoleChoice
                    key={member.role}
                    member={member}
                    busy={busy === member.user}
                    onSave={(role) => {
                      if (member.user === me && member.role === "admin") setDemoting({ member, role });
                      else void press(member.user, ...setRole(member, role), `The role of ${name} did not change.`);
                    }}
                  />
                )}
              </Cell>
              <Actions>
                {member.source === "github" ? null : (
                  <Button onClick={() => setRemoving(member)}>
                    Remove<span className="sr-only"> {name}</span>
                  </Button>
                )}
              </Actions>
            </Row>
          );
        })}
      </Table>
      <Suspense fallback={null}>
        {removing ? (
          <Confirm
            title={removing.user === me ? `Leave ${slug}?` : `Remove ${memberName(removing)} from ${slug}?`}
            action={removing.user === me ? "Leave" : "Remove"}
            onConfirm={async () => {
              const result = await send("remove", memberPath(slug, removing.user), { method: "DELETE" }, `${memberName(removing)} is no longer a member.`);
              return result.ok ? null : why(result.error);
            }}
            onClose={() => setRemoving(null)}
          >
            <p>
              {removing.user === me ? "You lose" : removing.kind === "service" ? "It loses" : "They lose"} access to every repository of {slug} at once, together with every token that was issued for it. Their runs and what they changed stay.
            </p>
          </Confirm>
        ) : null}
        {demoting ? (
          <Confirm
            title="Give up administering this organization?"
            action="Give it up"
            keep="Stay administrator"
            onConfirm={async () => {
              const [path, options, done] = setRole(demoting.member, demoting.role);
              const result = await send("demote", path, options, done);
              return result.ok ? null : why(result.error);
            }}
            onClose={() => setDemoting(null)}
          >
            <p>You can no longer manage {slug}, and only another administrator can undo this.</p>
          </Confirm>
        ) : null}
      </Suspense>
    </>
  );
}

/** A choice alone changes nothing: a select reports every option the arrow keys pass over. */
function RoleChoice({ member, busy, onSave }: { member: Member; busy: boolean; onSave: (role: Role) => void }) {
  const [role, setRole] = useState(member.role);
  return (
    <div className="-my-1 flex flex-wrap items-center gap-2">
      <select value={role} onChange={(event) => setRole(event.target.value as Role)} aria-label={`Role of ${memberName(member)}`} className="field w-36!">
        {ROLES.filter(({ value }) => member.kind === "person" || value !== "admin").map(({ value, label }) => (
          <option key={value} value={value}>
            {label}
          </option>
        ))}
      </select>
      {role === member.role ? null : (
        <Button busy={busy} onClick={() => onSave(role)}>
          Save<span className="sr-only"> the role of {memberName(member)}</span>
        </Button>
      )}
    </div>
  );
}

const USER = /^usr_[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;

export function AddMember({ slug }: { slug: string }) {
  const { busy, send } = useAccessChange();
  const { form, problems, show } = useProblems<"user">();

  async function submit(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    const target = event.currentTarget;
    const data = new FormData(target);
    const user = String(data.get("user")).trim();
    if (!show(USER.test(user) ? {} : { user: user ? "This is not a user ID. It starts with usr_ and is on the person's account page." : "Enter the person's user ID." })) return;
    const result = await send("add", memberPath(slug, user), { method: "PUT", body: { role: data.get("role") } }, "Added. They see the repositories you give them next.");
    if (result.ok) return target.reset();
    show(result.error.status === 404 ? { user: "No active account has this ID." } : { form: why(result.error) });
  }

  return (
    <Form ref={form} label="Add a member" onSubmit={submit} error={problems.form}>
      <Field label="User ID" hint="The person finds it on their account page. It starts with usr_." error={problems.user} className="max-w-md">
        {(wiring) => <input {...wiring} name="user" autoComplete="off" autoCapitalize="none" spellCheck={false} className="field font-mono" />}
      </Field>
      <Choices legend="Role" name="role" options={ROLES} chosen="reader" />
      <Button type="submit" busy={busy === "add"}>
        {busy === "add" ? "Adding…" : "Add member"}
      </Button>
    </Form>
  );
}
