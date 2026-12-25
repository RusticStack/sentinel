"use client";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { explain, post } from "@/api/browser";
import { count } from "@/lib/format";
import { Button } from "@/ui/button";
import { ShowOnce } from "@/ui/show-once";
import { withStepUp } from "@/ui/step-up";
import { toast } from "@/ui/toast";
import { Enroll, RECOVERY } from "./enroll";

export function SecondFactor({
  account,
  password,
  enrolled,
  pending,
  recovery_codes_remaining: left,
}: {
  account: string;
  password: boolean;
  enrolled: boolean;
  pending: boolean;
  recovery_codes_remaining: number;
}) {
  const router = useRouter();
  const [busy, setBusy] = useState(false);
  const [codes, setCodes] = useState<string[] | null>(null);

  if (!enrolled) return <Enroll account={account} password={password} pending={pending} onDone={() => router.refresh()} />;

  async function replace() {
    setBusy(true);
    const result = await withStepUp(() => post<{ recovery_codes: string[] }>("/api/v1/mfa/recovery-codes"));
    setBusy(false);
    if (result.ok) setCodes(result.value.recovery_codes);
    else toast("failed", `The recovery codes are the same as before. ${explain(result.error)}`);
  }

  return (
    <>
      <p>
        <strong className="text-pass">On.</strong> Sentinel asks for a code when a change needs one.
      </p>
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
        <p className="min-w-0 flex-1 basis-64">
          <span className={left <= 3 ? "text-warn" : ""}>{left ? `${count(left, "recovery code")} left.` : "No recovery codes left."}</span>{" "}
          <span className="text-quiet">New ones replace all the old ones.</span>
        </p>
        <Button busy={busy} onClick={replace}>
          {busy ? "Replacing…" : "Replace the codes"}
        </Button>
      </div>
      <p className="text-small text-quiet">
        To move to another device, or when the device and all codes are lost, an operator removes the app on the controller's host with{" "}
        <code className="font-mono">sentinel admin mfa disable</code>. That signs you out everywhere.
      </p>
      {codes ? (
        <ShowOnce
          {...RECOVERY}
          title="Your new recovery codes"
          secrets={codes}
          onDone={() => {
            setCodes(null);
            router.refresh();
          }}
        />
      ) : null}
    </>
  );
}
