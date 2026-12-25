"use client";
import { type ReactNode, useEffect, useMemo, useState } from "react";
import { explain, post } from "@/api/browser";
import { tooMany } from "@/lib/format";
import { encodeQr, qrPath } from "@/lib/qr";
import { totpKey } from "@/lib/totp";
import { Button } from "@/ui/button";
import { Copy } from "@/ui/copy";
import { Field } from "@/ui/field";
import { CurrentPassword, ForAccount, FormProblem, useForm } from "@/ui/form";
import { ShowOnce } from "@/ui/show-once";

export const RECOVERY = {
  lead: "Each of them confirms once that it is you when the app is not at hand. Keep them apart from the device with the app. They are not shown again.",
  file: "sentinel-recovery-codes.txt",
};

/** Sets up an authenticator app: proof of the account, the key, and a first code that shows the app has it. */
export function Enroll({
  account,
  password,
  typed,
  pending = false,
  other,
  onDone,
}: {
  account: string;
  /** Whether the account has a password to prove it with. */
  password: boolean;
  /** The password, where it was typed a moment ago and need not be asked for again. */
  typed?: string;
  pending?: boolean;
  /** Something to press beside the button. */
  other?: ReactNode;
  onDone: () => void;
}) {
  const [uri, setUri] = useState<string | null>(null);
  const [codes, setCodes] = useState<string[] | null>(null);
  const [stale, setStale] = useState(false);
  const asks = password && typed === undefined;
  const { form, busy, problems } = useForm(async (values) => {
    const given = typed ?? values.password;
    if (password && !given) return { password: "Enter your password." };
    const result = await post<{ provisioning_uri: string }>("/api/v1/mfa/enroll", password ? { password: given } : {});
    if (result.ok) return setUri(result.value.provisioning_uri);
    const { error } = result;
    if (error.details?.reason === "wrong_password") return { [asks ? "password" : "form"]: "That password was not accepted. Five wrong tries end your session." };
    if (error.status === 409) return onDone();
    if (error.details?.reauthenticate) setStale(true);
    return { form: error.status === 429 ? tooMany(error) : error.details?.reauthenticate ? "You signed in a while ago. Sign in again, then set up the app within ten minutes." : explain(error) };
  });

  if (codes) return <ShowOnce {...RECOVERY} title="Save your recovery codes" secrets={codes} onDone={onDone} />;
  if (uri) return <Confirm uri={uri} onCodes={setCodes} onCancel={() => setUri(null)} />;

  async function signInAgain() {
    await post("/api/v1/logout");
    location.assign("/login?next=/account");
  }

  return (
    <form {...form} className="space-y-4">
      {pending ? <p>You started this before and did not finish. Starting again makes a new key, and the earlier one stops working.</p> : null}
      {asks ? (
        <>
          <ForAccount name={account} />
          <CurrentPassword label="Your password" name="password" error={problems.password} />
        </>
      ) : null}
      <FormProblem>{problems.form}</FormProblem>
      <div className="flex flex-wrap gap-3">
        {stale ? (
          <Button onClick={signInAgain}>Sign in again</Button>
        ) : (
          <Button type="submit" look={other ? "primary" : "plain"} busy={busy}>
            {busy ? "Preparing…" : "Set up an app"}
          </Button>
        )}
        {other}
      </div>
    </form>
  );
}

function Confirm({ uri, onCodes, onCancel }: { uri: string; onCodes: (codes: string[]) => void; onCancel: () => void }) {
  // Drawn here: the key goes to no library and no service.
  const qr = useMemo(() => encodeQr(uri), [uri]);
  const key = totpKey(uri);
  const { form, busy, problems } = useForm(async ({ code = "" }) => {
    const digits = code.replace(/\s/g, "");
    if (!/^\d{6}$/.test(digits)) return { code: "Enter the six digits the app shows now." };
    const result = await post<{ recovery_codes: string[] }>("/api/v1/mfa/enroll/confirm", { code: digits });
    if (result.ok) return onCodes(result.value.recovery_codes);
    const { error } = result;
    if (error.details?.reason === "wrong_code") return { code: "That code was not accepted. Wait for the next one, and check that your device's clock is right." };
    if (error.status === 404) return { form: "This setup is over. Cancel it and start again." };
    return { form: error.status === 429 ? tooMany(error) : explain(error) };
  });
  useEffect(() => form.ref.current?.querySelector<HTMLInputElement>("[name=code]")?.focus({ preventScroll: true }), [form.ref]);
  return (
    <form {...form} className="space-y-4">
      <p>Scan this with an authenticator app, then enter the code it shows.</p>
      <div className="flex flex-wrap items-start gap-5">
        {qr ? (
          <svg viewBox={`0 0 ${qr.size + 8} ${qr.size + 8}`} className="size-48 shrink-0 rounded-panel" shapeRendering="crispEdges" role="img" aria-label="QR code with the key">
            <path fill="#fff" d={`M0 0h${qr.size + 8}v${qr.size + 8}H0z`} />
            <path fill="#000" d={qrPath(qr)} />
          </svg>
        ) : null}
        <div className="min-w-0 flex-1 basis-56 space-y-3">
          {key ? (
            <div>
              <p className="text-small text-quiet">Or enter this key by hand</p>
              <p className="mb-2 font-mono break-words select-all">{key}</p>
              <Copy text={key.replaceAll(" ", "")} what="the key" />
            </div>
          ) : null}
          <p className="text-small">
            <a href={uri} className="underline">
              Open the app on this device
            </a>
          </p>
        </div>
      </div>
      <Field label="Code from the app" error={problems.code}>
        {(wiring) => <input {...wiring} name="code" autoComplete="one-time-code" inputMode="numeric" className="field max-w-40 font-mono" />}
      </Field>
      <FormProblem>{problems.form}</FormProblem>
      <div className="flex flex-wrap gap-3">
        <Button type="submit" look="primary" busy={busy}>
          {busy ? "Checking…" : "Turn it on"}
        </Button>
        <Button onClick={onCancel}>Cancel</Button>
      </div>
    </form>
  );
}
