"use client";
import { type ReactNode, useEffect, useMemo, useState } from "react";
import { explain, post } from "@/api/browser";
import { BusyButton } from "@/components/form/busy-button";
import { Field } from "@/components/form/field";
import { FormProblem } from "@/components/form/form-problem";
import { CurrentPassword, ForAccount } from "@/components/form/password";
import { ShowOnce } from "@/components/form/show-once";
import { useForm } from "@/components/form/use-form";
import { CopyButton } from "@/components/run/copy-button";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { tooMany } from "@/lib/format";
import { encodeQr, qrPath } from "@/lib/qr";
import { totpKey } from "@/lib/totp";

const takeFocus = (heading: HTMLElement | null) => heading?.focus();

/** Takes the place of the form that made them, and the focus with it. */
export const RecoveryCodes = ({ codes, onDone }: { codes: string[]; onDone: () => void }) => (
  <section aria-labelledby="recovery-codes" className="flex max-w-120 flex-col gap-3">
    <div>
      <h2 id="recovery-codes" tabIndex={-1} ref={takeFocus} className="text-base font-medium outline-none">Store your recovery codes</h2>
      <p className="text-muted-foreground">Each of them confirms once that it is you when the app is not at hand. Keep them apart from the device with the app. They are not shown again.</p>
    </div>
    <ShowOnce secrets={codes} file="sentinel-recovery-codes.txt" done="I have stored them" onDone={onDone} />
  </section>
);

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

  if (codes) return <RecoveryCodes codes={codes} onDone={onDone} />;
  if (uri) return <Confirm uri={uri} onCodes={setCodes} onCancel={() => setUri(null)} />;

  async function signInAgain() {
    // The same person comes back at once, so the way they signed in stays remembered.
    await post("/api/v1/logout");
    location.assign("/login?next=/account");
  }

  return (
    <form {...form} className="flex flex-col gap-4">
      {pending ? <p>You started this before and did not finish. Starting again makes a new key, and the earlier one stops working.</p> : null}
      {asks ? (
        <>
          <ForAccount name={account} />
          <CurrentPassword label="Your password" name="password" error={problems.password} />
        </>
      ) : null}
      <FormProblem>{problems.form}</FormProblem>
      <div className="flex flex-wrap gap-2">
        {stale ? (
          <Button onClick={signInAgain}>Sign in again</Button>
        ) : (
          <BusyButton type="submit" variant={other ? "primary" : "secondary"} size={other ? "lg" : "md"} busy={busy}>
            {busy ? "Preparing…" : "Set up an app"}
          </BusyButton>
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
    <form {...form} className="flex flex-col gap-4">
      <p>Scan this with an authenticator app, then enter the code it shows.</p>
      <div className="flex flex-wrap items-start gap-5">
        {qr ? (
          <svg viewBox={`0 0 ${qr.size + 8} ${qr.size + 8}`} className="size-44 shrink-0 rounded-md border" shapeRendering="crispEdges" role="img" aria-label="QR code with the key">
            <path fill="#fff" d={`M0 0h${qr.size + 8}v${qr.size + 8}H0z`} />
            <path fill="#000" d={qrPath(qr)} />
          </svg>
        ) : null}
        <div className="flex min-w-0 flex-1 basis-56 flex-col items-start gap-3">
          {key ? (
            <div>
              <p className="text-muted-foreground">Or enter this key by hand</p>
              <p className="mt-1 mb-2 font-mono text-xs leading-5 wrap-anywhere select-all">{key}</p>
              <CopyButton text={key.replaceAll(" ", "")} size="sm">Copy the key</CopyButton>
            </div>
          ) : null}
          <a href={uri} className="underline decoration-line-strong hover:decoration-current">
            Open the app on this device
          </a>
        </div>
      </div>
      <Field label="Code from the app" error={problems.code}>
        {(wiring) => <Input large {...wiring} name="code" autoComplete="one-time-code" inputMode="numeric" className="max-w-40 font-mono tracking-widest" />}
      </Field>
      <FormProblem>{problems.form}</FormProblem>
      <div className="flex flex-wrap gap-2">
        <BusyButton type="submit" variant="primary" size="lg" busy={busy}>
          {busy ? "Checking…" : "Turn it on"}
        </BusyButton>
        <Button size="lg" onClick={onCancel}>Cancel</Button>
      </div>
    </form>
  );
}
