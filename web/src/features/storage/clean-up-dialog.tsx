"use client";
import { useEffect, useState } from "react";
import type { CleanupPreview } from "@/api/administration";
import { get } from "@/api/browser";
import type { Loaded } from "@/api/loaded";
import type { Security } from "@/api/types";
import { BusyButton } from "@/components/form/busy-button";
import { Choices } from "@/components/form/choices";
import { Field } from "@/components/form/field";
import { FormProblem } from "@/components/form/form-problem";
import { NeedsApp } from "@/components/form/needs-app";
import { CurrentPassword, ForAccount } from "@/components/form/password";
import { useChange, why } from "@/components/form/use-change";
import { useForm } from "@/components/form/use-form";
import { Load } from "@/components/page/load";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { NativeSelect } from "@/components/ui/native-select";
import { Skeleton } from "@/components/ui/skeleton";
import { bytes, count, timeOfDay, tooMany, utc } from "@/lib/format";
import { useZone } from "@/lib/zone";

interface CleanUpDialogProps {
  slug: string;
  path: string;
  repositories: string[];
  onClose: () => void;
}

interface Chosen {
  repo: string;
  preview: CleanupPreview;
}

/** Repositories named in the first dialog. */
const NAMED = 4;

/** What would go, and then once more with the name and the proof. */
export default function CleanUpDialog(props: CleanUpDialogProps) {
  const [chosen, setChosen] = useState<Chosen | null>(null);
  return (
    <Dialog open onOpenChange={(open) => open || props.onClose()}>
      {/* A dialog of its own for the last question, so that it is read out and takes the focus. */}
      <DialogContent key={chosen ? "last" : "first"}>{chosen ? <Last {...props} {...chosen} onBack={() => setChosen(null)} /> : <First {...props} onNext={setChosen} />}</DialogContent>
    </Dialog>
  );
}

function First({ slug, path, repositories, onClose, onNext }: CleanUpDialogProps & { onNext: (chosen: Chosen) => void }) {
  const [kind, setKind] = useState("logs");
  const [repo, setRepo] = useState("");
  const [age, setAge] = useState("30");
  const days = /^\d{1,4}$/.test(age.trim()) ? Number(age) : 0;
  const valid = days >= 1 && days <= 3650;
  const query = valid ? `kind=${kind}&older_than_days=${days}${repo ? `&repo=${encodeURIComponent(repo)}` : ""}` : null;
  const [found, setFound] = useState<{ query: string; preview: Loaded<CleanupPreview> } | null>(null);
  const [again, setAgain] = useState(0);
  useEffect(() => {
    if (!query) return;
    const stop = new AbortController();
    // Not with every digit that is typed.
    const ask = () => {
      get<CleanupPreview>(`${path}?${query}`, stop.signal).then(
        (preview) => {
          // Somebody else's count of the same organization is still running.
          if (!preview.ok && preview.error.status === 429 && !stop.signal.aborted) timer = setTimeout(ask, preview.error.retry_after_ms ?? 2000);
          else setFound({ query, preview });
        },
        () => {},
      );
    };
    let timer = setTimeout(ask, 250);
    return () => {
      clearTimeout(timer);
      stop.abort();
    };
  }, [path, query, again]);
  const current = found?.query === query ? found.preview : null;
  const preview = current?.ok ? current.value : null;
  return (
    <form
      noValidate
      className="flex flex-col gap-4"
      onSubmit={(event) => {
        event.preventDefault();
        if (preview?.items) onNext({ repo, preview });
      }}
    >
      <DialogHeader>
        <DialogTitle>Delete old logs or artifacts</DialogTitle>
        <DialogDescription>Only of runs that have ended. What is pinned stays, as long as it still is when the deleting begins.</DialogDescription>
      </DialogHeader>
      <Choices
        legend="What"
        name="kind"
        chosen={kind}
        onChoose={setKind}
        options={[
          { value: "logs", label: "Logs", hint: "What jobs printed. The run says who deleted it." },
          { value: "artifacts", label: "Artifacts", hint: "Files that runs stored." },
        ]}
      />
      <Field label="Repository">
        {(wiring) => (
          <NativeSelect {...wiring} name="repo" className="w-full [&>select]:w-full" value={repo} onChange={(event) => setRepo(event.currentTarget.value)}>
            <option value="">All of {slug}</option>
            {repositories.map((name) => (
              <option key={name} value={name}>
                {name}
              </option>
            ))}
          </NativeSelect>
        )}
      </Field>
      <Field label="Older than, in days" error={valid ? null : "From 1 to 3650 days."}>
        {(wiring) => <Input {...wiring} name="days" inputMode="numeric" value={age} onChange={(event) => setAge(event.currentTarget.value)} />}
      </Field>
      <div role="status" className="min-h-24 border-t pt-3">
        {!query ? null : current ? (
          <Load of={current} what="what would go" inside onRetry={() => (setFound(null), setAgain(again + 1))}>
            {(value) => <Goes {...value} />}
          </Load>
        ) : (
          <>
            <span className="sr-only">Counting what would go</span>
            <Skeleton className="h-6 w-1/2" />
          </>
        )}
      </div>
      <DialogFooter>
        <Button onClick={onClose}>Cancel</Button>
        <Button type="submit" variant="primary" disabled={!preview?.items}>
          Continue
        </Button>
      </DialogFooter>
    </form>
  );
}

const inRuns = ({ kind, bytes: size, runs }: CleanupPreview) => `${kind === "artifacts" ? "Up to " : ""}${bytes(size)} in ${count(runs, "run")}`;

function Goes(preview: CleanupPreview) {
  const { kind, items, pinned, oldest_ms, newest_ms, repos, more_repos } = preview;
  const stays = pinned ? `${count(pinned, kind === "logs" ? "log" : "artifact")} ${pinned === 1 ? "stays" : "stay"}, because ${kind === "logs" ? "the run has a pinned artifact" : "of a pin"}.` : null;
  if (!items) return <p className="text-muted-foreground">Nothing is that old. {stays}</p>;
  const rest = more_repos + Math.max(0, repos.length - NAMED);
  return (
    <div className="flex flex-col gap-2">
      <p className="text-xl">{inRuns(preview)}</p>
      <p className="text-muted-foreground">
        {count(items, kind === "logs" ? "log" : "artifact")}
        {oldest_ms !== null && newest_ms !== null ? `, from ${utc(oldest_ms)} to ${utc(newest_ms)}` : ""}. {stays}
      </p>
      <ul aria-label="By repository" className="flex flex-col gap-1">
        {repos.slice(0, NAMED).map(({ name, bytes: size }) => (
          <li key={name} className="flex justify-between gap-6">
            <span title={name} className="truncate">
              {name}
            </span>
            <span className="shrink-0">{bytes(size)}</span>
          </li>
        ))}
        {rest ? <li className="text-muted-foreground">And {count(rest, "more repository", "more repositories")}</li> : null}
      </ul>
    </div>
  );
}

function Last({ slug, path, repo, preview, onBack, onClose }: CleanUpDialogProps & Chosen & { onBack: () => void }) {
  const [security, setSecurity] = useState<Loaded<Security> | null>(null);
  const read = () => void get<Security>("/api/v1/me/security").then(setSecurity);
  useEffect(read, []);
  if (security?.ok && !security.value.password && !security.value.mfa.enrolled) return <NeedsApp onClose={onClose} />;
  return (
    <>
      <DialogHeader>
        <DialogTitle>
          Delete {count(preview.items, preview.kind === "logs" ? "log" : "artifact")} of {repo || slug} for good?
        </DialogTitle>
        <DialogDescription>
          {inRuns(preview)}
          {repo ? "" : ", of all its repositories"}. Nobody can bring them back. It begins in ten minutes; until then it can be called off here.
          {preview.kind === "artifacts" ? " Their space comes free a day later." : ""}
        </DialogDescription>
      </DialogHeader>
      {security ? (
        <Load of={security} what="how you can confirm it" inside onRetry={read}>
          {({ password, mfa }) => <Proof {...{ slug, path, repo, preview, onBack, onClose }} password={password} code={mfa.enrolled} />}
        </Load>
      ) : (
        <div role="status" className="flex flex-col gap-3">
          <span className="sr-only">Reading how you can confirm it</span>
          <Skeleton className="h-10" />
          <Skeleton className="h-10" />
        </div>
      )}
    </>
  );
}

interface ProofProps extends Chosen {
  slug: string;
  path: string;
  password: boolean;
  code: boolean;
  onBack: () => void;
  onClose: () => void;
}

/** It is asked for each time, also when a proof was given a minute ago. */
function Proof({ slug, path, repo, preview, password, code, onBack, onClose }: ProofProps) {
  const name = repo || slug;
  const zone = useZone();
  const { send } = useChange();
  const [recovery, setRecovery] = useState(false);
  const { form, busy, problems } = useForm(async (typed) => {
    const given = (typed.code ?? "").replace(/\s/g, "");
    if (typed.confirm?.trim() !== name) return { confirm: `Type ${name}, exactly like that.` };
    if (password && !typed.password) return { password: "Enter your password." };
    if (code && (recovery ? !given : !/^\d{6}$/.test(given))) return { code: recovery ? "Enter one of your recovery codes." : "Enter the six digits the app shows now." };
    const body = { kind: preview.kind, repo: repo || undefined, before_ms: preview.before_ms, confirm: name, password: password ? typed.password : undefined, code: code ? given : undefined, method: code && recovery ? "recovery" : undefined };
    const result = await send<{ starts_ms: number }>("clean", path, { body }, ({ starts_ms }) => `The ${preview.kind} of ${name} are deleted from ${timeOfDay(starts_ms, zone)} on. Until then it can be called off.`);
    if (result.ok) return onClose();
    const { status, code: kind, details } = result.error;
    if (details?.reason === "wrong_password") return { password: "That password was not accepted." };
    if (details?.reason === "wrong_code") return { code: recovery ? "That code was not accepted. Each recovery code works once." : "That code was not accepted. Wait for the next one, and check that your device's clock is right." };
    if (status === 409 && kind === "conflict") return { form: `${slug} has too many clean-ups that have not ended. Wait for one, or call one off.` };
    return { form: status === 429 ? tooMany(result.error) : why(result.error) };
  });
  // The dialog opened before it knew what to ask for.
  useEffect(() => form.ref.current?.querySelector<HTMLInputElement>("[name=confirm]")?.focus(), [form.ref]);
  return (
    <form {...form} className="flex flex-col gap-4">
      <Field label={`Type ${name} to confirm`} error={problems.confirm}>
        {(wiring) => <Input {...wiring} name="confirm" autoComplete="off" autoCapitalize="none" spellCheck={false} />}
      </Field>
      {password ? (
        <>
          <ForAccount name="" />
          <CurrentPassword label="Your password" name="password" error={problems.password} />
        </>
      ) : null}
      {code ? (
        <Field
          key={recovery ? "recovery" : "totp"}
          label={recovery ? "Recovery code" : "Code from your authenticator app"}
          error={problems.code}
          hint="Five wrong tries end your session."
          aside={
            <button type="button" className="text-muted-foreground underline hover:text-foreground" onClick={() => setRecovery(!recovery)}>
              {recovery ? "Use the app" : "Use a recovery code"}
            </button>
          }
        >
          {(wiring) => <Input {...wiring} name="code" autoComplete={recovery ? "off" : "one-time-code"} inputMode={recovery ? undefined : "numeric"} autoCapitalize="none" spellCheck={false} className="font-mono" />}
        </Field>
      ) : null}
      <FormProblem>{problems.form}</FormProblem>
      <DialogFooter>
        <Button onClick={onBack}>Back</Button>
        <BusyButton type="submit" variant="danger" busy={busy}>
          Delete them for good
        </BusyButton>
      </DialogFooter>
    </form>
  );
}
