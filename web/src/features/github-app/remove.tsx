"use client";
import { lazy, Suspense, useState } from "react";
import type { GithubAppFacts } from "@/api/types";
import { why } from "@/components/form/use-change";
import { Button } from "@/components/ui/button";
import { ReasonQuestion, useAccessChange } from "@/features/organization/reason";

const Confirm = lazy(() => import("@/components/form/confirm"));

/** `organization`: whose App it is; without one it is the shared App. */
export function RemoveApp({ app, organization }: { app: GithubAppFacts; organization?: string }) {
  const { send } = useAccessChange();
  const [asking, setAsking] = useState(false);
  async function remove(): Promise<string | null> {
    const path = organization ? `/api/v1/tenants/${encodeURIComponent(organization)}/github/app` : "/api/v1/github/app";
    const result = await send("remove", path, { method: "DELETE" }, `${app.name} is removed here. Delete it on GitHub too.`);
    return result.ok ? null : why(result.error);
  }
  return (
    <div className="flex flex-wrap items-center gap-x-6 gap-y-2.5 border-t px-(--gutter) py-3">
      <p className="min-w-0 flex-1 basis-72 text-muted-foreground">Repositories that came through the App stop building when it is removed. Their runs stay.</p>
      <Button variant="danger" size="sm" aria-haspopup="dialog" onClick={() => setAsking(true)}>
        Remove the App
      </Button>
      <Suspense fallback={null}>
        {asking ? (
          <Confirm title={`Remove ${app.name}?`} action="Remove" leaves question={<ReasonQuestion />} onConfirm={remove} onClose={() => setAsking(false)}>
            <p>
              {organization ? `The repositories of ${organization} that came through it` : "The repositories of every organization that uses it"} stop building at once, results no longer reach GitHub, and nobody can sign in with it. The controller forgets its keys.
            </p>
            <p>
              On GitHub the App stays until you{" "}
              <a href={app.html_url} className="underline">
                delete it there
              </a>
              .
            </p>
          </Confirm>
        ) : null}
      </Suspense>
    </div>
  );
}
