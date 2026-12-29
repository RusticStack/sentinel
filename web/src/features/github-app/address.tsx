"use client";
import { lazy, Suspense, useState } from "react";
import { why } from "@/components/form/use-change";
import { Section } from "@/components/page/section";
import { CopyButton } from "@/components/run/copy-button";
import { Button } from "@/components/ui/button";
import { ReasonQuestion, useAccessChange } from "@/features/organization/reason";

const Confirm = lazy(() => import("@/components/form/confirm"));

/** Where the people of an organization sign in through its own App. Nobody can guess the address, so it can be renewed. */
export function SignInAddress({ slug, url }: { slug: string; url: string }) {
  const { send } = useAccessChange();
  const [asking, setAsking] = useState(false);
  async function renew(): Promise<string | null> {
    const result = await send("renew", `/api/v1/tenants/${encodeURIComponent(slug)}/github/app/sign-in-address`, { method: "POST" }, "The address is renewed. Pass on the new one.");
    return result.ok ? null : why(result.error);
  }
  return (
    <Section title="Sign-in address" id="sign-in">
      <div className="flex flex-col gap-3 px-(--gutter) pb-4">
        <p className="max-w-[72ch] text-muted-foreground">People of {slug} sign in with GitHub here. Give the address only to them: whoever opens it sees the App. Invitations lead there by themselves.</p>
        <p className="font-mono text-xs break-all select-all">{url}</p>
        <div className="flex flex-wrap gap-2">
          <CopyButton text={url} size="sm">
            Copy the address
          </CopyButton>
          <Button size="sm" aria-haspopup="dialog" onClick={() => setAsking(true)}>
            Renew it
          </Button>
        </div>
      </div>
      <Suspense fallback={null}>
        {asking ? (
          <Confirm title="Renew the sign-in address?" action="Renew" question={<ReasonQuestion />} onConfirm={renew} onClose={() => setAsking(false)}>
            <p>The address of now stops working at once, also in invitations that were sent. Everybody who signs in with GitHub needs the new one. Nobody is signed out.</p>
          </Confirm>
        ) : null}
      </Suspense>
    </Section>
  );
}
