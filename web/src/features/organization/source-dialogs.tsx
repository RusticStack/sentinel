"use client";
import { useState } from "react";
import type { BoundSource, Credential } from "@/api/sources";
import { BusyButton } from "@/components/form/busy-button";
import { Field } from "@/components/form/field";
import { FormProblem } from "@/components/form/form-problem";
import { useChange, why } from "@/components/form/use-change";
import { type Problems, useForm } from "@/components/form/use-form";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { NativeSelect } from "@/components/ui/native-select";
import { Textarea } from "@/components/ui/textarea";
import { HookToken, type IssuedToken } from "./hook-token";
import { everyRefOr, INTERVALS, every, pathProblem, REFS_PROBLEM, refsOf, refsText, writersOf, writersText } from "./source-words";

export type Asked = "change" | "token";

interface SourceDialogProps {
  path: string;
  name: string;
  source: BoundSource;
  onClose: () => void;
}

export default function SourceDialogs({ asked, ...props }: SourceDialogProps & { asked: Asked }) {
  return asked === "change" ? <ChangeSource {...props} /> : <NewHookToken {...props} />;
}

function ChangeSource({ path, name, source, onClose }: SourceDialogProps) {
  const { busy, send } = useChange();
  const ssh = source.remote.startsWith("ssh:");
  const git = source.kind === "git";
  // A removed repository's credential was destroyed, so there is none to keep.
  const [signIn, setSignIn] = useState(source.revoked ? (ssh ? "key" : "none") : "keep");
  const [looks, setLooks] = useState(source.polling ? String(source.polling.interval_ms) : "");
  const text = { autoComplete: "off", autoCapitalize: "none", spellCheck: false } as const;
  const intervals = INTERVALS.some(([ms]) => ms === source.polling?.interval_ms) || !source.polling ? INTERVALS : [[source.polling.interval_ms, every(source.polling.interval_ms)] as const, ...INTERVALS];

  const { form, problems } = useForm(async (values): Promise<Problems | void> => {
    const refs = refsOf(values.refs ?? "");
    const watched = looks ? refsOf(values.watched ?? "") : [];
    const file = (values.path ?? "").trim();
    const writers = writersOf(values.writers ?? "");
    const wrong: Problems = {
      refs: refs ? undefined : REFS_PROBLEM,
      writers: writers === undefined ? REFS_PROBLEM : undefined,
      path: pathProblem(file),
      watched: watched ? (looks && !watched.length ? "Name at least one branch." : undefined) : REFS_PROBLEM,
      private_key: signIn === "key" && !values.private_key?.trim() ? "Paste the private key." : undefined,
      username: signIn === "token" && !values.username ? "Enter the user name." : undefined,
      secret: signIn === "token" && !values.secret ? "Enter the token." : undefined,
    };
    if (Object.values(wrong).some(Boolean) || !refs || !watched) return wrong;
    const credential: Credential | null = signIn === "key" ? { kind: "ssh", private_key: `${values.private_key!.trim()}\n` } : signIn === "token" ? { kind: "https", username: values.username!, secret: values.secret! } : signIn === "none" ? { kind: "none" } : null;
    const result = await send(
      "change",
      path,
      {
        method: "PUT",
        body: {
          version: source.version,
          allowed_refs: everyRefOr(refs),
          pipeline_path: file,
          polling: looks ? { interval_ms: Number(looks), refs: watched } : null,
          ...(source.write_refs && values.writers !== writersText(source.write_refs) ? { write_refs: writers } : null),
          ...(git && credential ? { credential } : null),
        },
      },
      source.revoked ? `${name} is connected again.` : `The source of ${name} is changed.`,
    );
    if (result.ok) return onClose();
    if (result.error.details?.reason === "version") return { form: "Somebody else changed it meanwhile. Close this and look at what it says now." };
    if (result.error.details?.reason === "destination_not_allowed") return { form: "A platform administrator no longer allows this Git server." };
    return { form: why(result.error) };
  });

  return (
    <Dialog open onOpenChange={(open) => open || onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{source.revoked ? `Connect ${name} again` : `Change the source of ${name}`}</DialogTitle>
          <DialogDescription className="break-all">{source.remote}</DialogDescription>
        </DialogHeader>
        <form {...form} className="flex flex-col gap-4">
          <Field label="May build" hint="Branches with commas between them, tags as tags/v*. Empty: every one." error={problems.refs}>
            {(wiring) => <Input {...wiring} {...text} name="refs" defaultValue={refsText(source.allowed_refs)} placeholder="Every branch and tag" />}
          </Field>
          {source.write_refs ? (
            <Field label="Jobs may write from" hint="Where a job that declares it gets a GitHub token that writes, named like above. Empty: the default branch and tags. “none”: nowhere." error={problems.writers}>
              {(wiring) => <Input {...wiring} {...text} name="writers" defaultValue={writersText(source.write_refs!)} placeholder="The default branch and tags" />}
            </Field>
          ) : null}
          <Field label="Pipeline file" error={problems.path}>
            {(wiring) => <Input {...wiring} {...text} name="path" defaultValue={source.pipeline_path} className="font-mono" />}
          </Field>
          <Field label="Look for pushes" hint={git ? "Without this, runs start by a hook or by hand." : "Only needed where GitHub cannot reach this deployment."}>
            {(wiring) => (
              <NativeSelect {...wiring} value={looks} onChange={(event) => setLooks(event.target.value)} className="w-full">
                <option value="">Never</option>
                {intervals.map(([ms, label]) => (
                  <option key={ms} value={ms}>
                    Every {label}
                  </option>
                ))}
              </NativeSelect>
            )}
          </Field>
          {looks ? (
            <Field label="Look at" error={problems.watched}>
              {(wiring) => <Input {...wiring} {...text} name="watched" defaultValue={source.polling ? refsText(source.polling.refs) || "*, tags/*" : "main"} />}
            </Field>
          ) : null}
          {git ? (
            <Field label="Sign-in" hint={source.revoked ? "The one from before was destroyed." : "The stored one cannot be shown."}>
              {(wiring) => (
                <NativeSelect {...wiring} value={signIn} onChange={(event) => setSignIn(event.target.value)} className="w-full">
                  {source.revoked ? null : <option value="keep">Keep the stored one</option>}
                  {ssh ? (
                    <option value="key">{source.revoked ? "Deploy key" : "A new deploy key"}</option>
                  ) : (
                    <>
                      <option value="none">None, everybody may read it</option>
                      <option value="token">{source.revoked ? "User name and token" : "A new user name and token"}</option>
                    </>
                  )}
                </NativeSelect>
              )}
            </Field>
          ) : null}
          {signIn === "key" ? (
            <Field label="Deploy key" hint="The private half, without a passphrase." error={problems.private_key}>
              {(wiring) => <Textarea {...wiring} {...text} name="private_key" rows={4} placeholder="-----BEGIN OPENSSH PRIVATE KEY-----" className="font-mono text-xs!" />}
            </Field>
          ) : null}
          {signIn === "token" ? (
            <>
              <Field label="User name" error={problems.username}>
                {(wiring) => <Input {...wiring} {...text} name="username" />}
              </Field>
              <Field label="Token or password" error={problems.secret}>
                {(wiring) => <Input {...wiring} type="password" name="secret" autoComplete="new-password" />}
              </Field>
            </>
          ) : null}
          <FormProblem>{problems.form}</FormProblem>
          <DialogFooter>
            <Button onClick={onClose}>Cancel</Button>
            <BusyButton type="submit" variant="primary" busy={busy === "change"}>
              {busy === "change" ? "Saving…" : source.revoked ? "Connect" : "Save"}
            </BusyButton>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

function NewHookToken({ path, name, source, onClose }: SourceDialogProps) {
  const { busy, send } = useChange();
  const [issued, setIssued] = useState<IssuedToken | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  async function issue() {
    const result = await send<IssuedToken>("token", `${path}/hook-token`, {});
    if (result.ok) setIssued(result.value);
    else setProblem(why(result.error));
  }
  return (
    // What is shown once is not lost to a press beside the dialog.
    <Dialog open dismissible={issued === null} onOpenChange={(open) => open || onClose()}>
      <DialogContent closeButton={!issued} className={issued ? "max-w-xl!" : ""}>
        <DialogHeader>
          <DialogTitle>{issued ? `The hook of ${name}` : source.hook_token_ms ? "Make a new hook token?" : "Set up a hook"}</DialogTitle>
          {issued ? null : (
            <DialogDescription>
              {source.hook_token_ms ? "The token from before stops working at once: the Git server reports no pushes until it has the new one." : "The Git server then reports each push, and runs start at once. It needs a token, which Sentinel shows one time."}
            </DialogDescription>
          )}
        </DialogHeader>
        {issued ? (
          <HookToken of={issued} name={name} inside onDone={onClose} />
        ) : (
          <>
            <FormProblem>{problem}</FormProblem>
            <DialogFooter>
              <Button onClick={onClose}>Cancel</Button>
              <BusyButton variant="primary" busy={busy === "token"} onClick={issue}>
                {source.hook_token_ms ? "Make a new token" : "Make a token"}
              </BusyButton>
            </DialogFooter>
          </>
        )}
      </DialogContent>
    </Dialog>
  );
}
