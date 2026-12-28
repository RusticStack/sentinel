"use client";
import { useRouter } from "next/navigation";
import { lazy, Suspense, useState } from "react";
import { post } from "@/api/browser";
import { BusyButton } from "@/components/form/busy-button";
import { toast } from "@/components/form/messages";
import { withStepUp } from "@/components/form/step-up";
import { why } from "@/components/form/use-change";
import { Button } from "@/components/ui/button";
import { count } from "@/lib/format";
import { FORM, Standing } from "./setting";
import { useUnfold } from "./use-unfold";

const load = () => import("./enroll");
const Enroll = lazy(() => load().then((all) => ({ default: all.Enroll })));
const RecoveryCodes = lazy(() => load().then((all) => ({ default: all.RecoveryCodes })));

interface SecondFactorProps {
  account: string;
  password: boolean;
  enrolled: boolean;
  pending: boolean;
  recovery_codes_remaining: number;
}

/** The form comes after the press that asks for it, too late for `useUnfold`. */
const focusFirst = (form: HTMLElement | null) => form?.querySelector<HTMLElement>("input:not([tabindex='-1'])")?.focus();

/** So few left that they may be gone when they are needed. */
const FEW = 3;

export function SecondFactor({ account, password, enrolled, pending, recovery_codes_remaining: left }: SecondFactorProps) {
  const router = useRouter();
  const { open, place, turn } = useUnfold();
  const [busy, setBusy] = useState(false);
  const [codes, setCodes] = useState<string[] | null>(null);

  async function replace() {
    setBusy(true);
    // First what shows them: new codes that nobody sees would be lost, and the old ones with them.
    if (!(await load().catch(() => null))) {
      setBusy(false);
      return toast("failed", "The recovery codes are the same as before. The page could not load the rest of itself: reload it and try again.");
    }
    const result = await withStepUp(() => post<{ recovery_codes: string[] }>("/api/v1/mfa/recovery-codes"));
    setBusy(false);
    if (result.ok) setCodes(result.value.recovery_codes);
    else toast("failed", `The recovery codes are the same as before. ${why(result.error)}`);
  }

  if (codes) {
    return (
      <Suspense fallback={null}>
        <RecoveryCodes
          codes={codes}
          onDone={() => {
            setCodes(null);
            router.refresh();
          }}
        />
      </Suspense>
    );
  }
  if (!enrolled) {
    return (
      <div ref={place}>
        {open ? (
          <Suspense fallback={null}>
            <div ref={focusFirst} className={FORM}>
              <Enroll
                account={account}
                password={password}
                pending={pending}
                other={
                  <Button size="lg" onClick={() => turn(false)}>
                    Cancel
                  </Button>
                }
                onDone={() => {
                  turn(false);
                  router.refresh();
                }}
              />
            </div>
          </Suspense>
        ) : (
          <Standing
            action={
              <Button size="sm" onPointerEnter={load} onFocus={load} onClick={() => turn(true)}>
                Set up an app
              </Button>
            }
          >
            <span className="text-warn">Off.</span> <span className="text-muted-foreground">Whoever takes over your session can change whatever you can.</span>
          </Standing>
        )}
      </div>
    );
  }
  return (
    <>
      <Standing>
        <span className="text-pass">On.</span> <span className="text-muted-foreground">You are asked for a code when a change needs one.</span>
      </Standing>
      <Standing
        action={
          <BusyButton size="sm" busy={busy} onClick={replace}>
            {busy ? "Replacing…" : "Replace the codes"}
          </BusyButton>
        }
      >
        <span className={left <= FEW ? "text-warn" : ""}>{left ? `${count(left, "recovery code")} left.` : "No recovery codes left."}</span> <span className="text-muted-foreground">New ones replace all the old ones.</span>
      </Standing>
      <p className="max-w-[72ch] text-xs text-muted-foreground">
        To move to another device, or when the device and all codes are lost, an administrator of the platform removes the app on the controller's machine with <code className="font-mono">sentinel admin mfa disable</code>. That signs you out everywhere.
      </p>
    </>
  );
}
