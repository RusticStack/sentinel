"use client";
import { lazy, Suspense, useState } from "react";
import { change } from "@/api/browser";
import type { Grant, Session } from "@/api/types";
import { useChange, why } from "@/components/form/use-change";
import { type Column, DataTable } from "@/components/table/data-table";
import { Ago } from "@/components/time/elapsed";
import { Button } from "@/components/ui/button";
import { scopeWords } from "@/features/organization/service-words";
import { appName } from "./app-name";

const Confirm = lazy(() => import("@/components/form/confirm"));

const SignOut = ({ what, onClick }: { what: string; onClick: () => void }) => (
  <Button variant="ghost" size="sm" className="-my-1 -mr-2.5 align-middle" aria-haspopup="dialog" onClick={onClick}>
    Sign out<span className="sr-only"> {what}</span>
  </Button>
);

const browserOf = ({ agent }: Session) => agent ?? "A browser that does not say which";

export function Sessions({ sessions }: { sessions: Session[] }) {
  const { send } = useChange();
  const [ending, setEnding] = useState<Session | null>(null);
  const columns: Column<Session>[] = [
    {
      head: "Browser",
      width: "md:w-[34%]",
      cell: (session) => (
        <>
          <span className="truncate">{browserOf(session)}</span>
          {session.current ? <span className="shrink-0 pl-2 font-normal text-pass">this one</span> : null}
        </>
      ),
    },
    {
      head: "From",
      width: "md:w-[34%]",
      cell: ({ address }) =>
        address && (
          <span title={address} className="block truncate font-mono text-xs">
            {address}
          </span>
        ),
    },
    { head: "Last seen", cell: ({ current, last_seen_ms }) => (current ? <span className="max-md:lowercase">Now</span> : <Ago ms={last_seen_ms} />) },
    { head: "Actions", silent: true, width: "md:w-28", align: "end", phone: "side", cell: (session) => <SignOut what={browserOf(session)} onClick={() => setEnding(session)} /> },
  ];

  async function end(): Promise<string | null> {
    if (!ending) return null;
    const path = `/api/v1/me/sessions/${ending.id}`;
    if (ending.current) {
      const result = await change(path, { method: "DELETE" });
      if (!result.ok) return why(result.error);
      location.assign("/login");
      return null;
    }
    const result = await send("end", path, { method: "DELETE" }, `${browserOf(ending)} is signed out.`);
    return result.ok || result.error.status === 404 ? null : why(result.error);
  }
  return (
    <>
      <DataTable label="Browsers" columns={columns} groups={[{ key: "all", rows: sessions }]} rowKey={({ id }) => id} />
      <Suspense fallback={null}>
        {ending ? (
          <Confirm title={ending.current ? "Sign out here?" : `Sign out ${browserOf(ending)}?`} action="Sign out" keep="Stay signed in" leaves onConfirm={end} onClose={() => setEnding(null)}>
            <p>{ending.current ? "You leave this page, and sign in again to come back." : "Whoever uses that browser has to sign in again. Tokens of service accounts that were made there end as well. If it was not you, change your password."}</p>
          </Confirm>
        ) : null}
      </Suspense>
    </>
  );
}

export function Apps({ grants }: { grants: Grant[] }) {
  const { send } = useChange();
  const [ending, setEnding] = useState<Grant | null>(null);
  const columns: Column<Grant>[] = [
    { head: "App", width: "md:w-[24%]", cell: (grant) => <span className="truncate">{appName(grant)}</span> },
    {
      head: "It may",
      width: "md:w-[46%]",
      flows: true,
      cell: ({ scope, repo, tenant }) => (
        <span className="break-words">
          {scopeWords(scope)}
          {repo ? <span className="text-faint">, in one repository</span> : tenant ? <span className="text-faint">, in one organization</span> : null}
        </span>
      ),
    },
    { head: "Last used", cell: ({ last_used_ms }) => (last_used_ms === null ? <span className="text-faint max-md:lowercase">Never<span className="md:sr-only"> used</span></span> : <><span className="md:sr-only">used </span><Ago ms={last_used_ms} /></>) },
    { head: "Actions", silent: true, width: "md:w-28", align: "end", phone: "side", cell: (grant) => <SignOut what={appName(grant)} onClick={() => setEnding(grant)} /> },
  ];

  async function revoke(): Promise<string | null> {
    if (!ending) return null;
    const result = await send("end", `/api/v1/grants/${ending.id}`, { method: "DELETE" }, `${appName(ending)} is signed out.`);
    return result.ok || result.error.status === 404 ? null : why(result.error);
  }
  return (
    <>
      <DataTable label="Apps" columns={columns} groups={[{ key: "all", rows: grants }]} rowKey={({ id }) => id} />
      <Suspense fallback={null}>
        {ending ? (
          <Confirm title={`Sign out ${appName(ending)}?`} action="Sign out" keep="Keep it signed in" leaves onConfirm={revoke} onClose={() => setEnding(null)}>
            <p>It loses access at once, and anything it is doing for you stops. Runs it started go on. To use it again, sign in there again.</p>
          </Confirm>
        ) : null}
      </Suspense>
    </>
  );
}
