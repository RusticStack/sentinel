"use client";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { explain, remove } from "@/api/browser";
import type { Grant } from "@/api/types";
import { Button, buttonLook } from "@/ui/button";
import Confirm from "@/ui/confirm";
import { Ago, useSeconds } from "@/ui/time";
import { toast } from "@/ui/toast";
import { appName } from "./app-name";

/** The controller lists this many at most. */
const LISTED = 100;

export function Apps({ grants }: { grants: Grant[] }) {
  const router = useRouter();
  const now = useSeconds(false);
  const [ending, setEnding] = useState<Grant | null>(null);
  const live = grants.filter(({ revoked, expires_ms }) => !revoked && expires_ms > now);

  async function revoke(): Promise<string | null> {
    if (!ending) return null;
    const result = await remove(`/api/v1/grants/${ending.id}`);
    if (!result.ok && result.error.status !== 404) return explain(result.error);
    toast("done", `${appName(ending)} is signed out.`);
    router.refresh();
    return null;
  }

  return (
    <>
      {live.length ? (
        <ul className="border-t border-edge">
          {live.map((grant) => (
            <li key={grant.id} className="flex flex-wrap items-center gap-x-6 gap-y-2 border-b border-line py-2.5">
              <div className="min-w-0 flex-1 basis-60">
                <h3 className="font-semibold break-words">{appName(grant)}</h3>
                <p className="text-small text-quiet">
                  Signed in <Ago ms={grant.created_ms} />
                  {grant.last_used_ms === null ? ", never used" : null}
                  {grant.last_used_ms === null ? null : (
                    <>
                      , last used <Ago ms={grant.last_used_ms} />
                    </>
                  )}
                  {grant.repo ? ". Limited to one repository" : grant.tenant ? ". Limited to one organization" : ""}
                </p>
                <p className="font-mono text-small break-words text-quiet">{grant.scope}</p>
              </div>
              <Button onClick={() => setEnding(grant)}>
                Sign out<span className="sr-only"> {appName(grant)}</span>
              </Button>
            </li>
          ))}
        </ul>
      ) : (
        <p>No app is signed in as you.</p>
      )}
      {grants.length >= LISTED ? <p className="text-small text-quiet">Only the {LISTED} newest sign-ins are looked at. Older ones may still be active.</p> : null}
      <p className="flex flex-wrap items-center gap-x-4 gap-y-2">
        <span className="min-w-0 flex-1 basis-64">Signing in a tool that shows you a short code?</span>
        <a href="/device" className={buttonLook()}>
          Enter a device code
        </a>
      </p>
      <p className="text-small text-quiet">
        Your sessions in other browsers are not listed here. To end all of them, change your password. An operator can end one of them on the controller's
        host with <code className="font-mono">sentinel admin session revoke</code>.
      </p>
      {ending ? (
        <Confirm title={`Sign out ${appName(ending)}?`} action="Sign out" keep="Keep it signed in" onConfirm={revoke} onClose={() => setEnding(null)}>
          <p>It loses access at once, and anything it is doing for you stops. Runs it started go on. To use it again, sign in there again.</p>
        </Confirm>
      ) : null}
    </>
  );
}
