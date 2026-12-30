"use client";
import { useEffect, useState } from "react";
import type { CleanupPreview } from "@/api/administration";
import type { Loaded } from "@/api/loaded";
import { Choices } from "@/components/form/choices";
import { Field } from "@/components/form/field";
import { LastStep } from "@/components/form/last-step";
import { useChange } from "@/components/form/use-change";
import { Load } from "@/components/page/load";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { NativeSelect } from "@/components/ui/native-select";
import { Skeleton } from "@/components/ui/skeleton";
import { count, timeOfDay } from "@/lib/format";
import { useZone } from "@/lib/zone";
import { countGoes } from "./count";
import { Goes, inRuns } from "./goes";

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
    const timer = setTimeout(() => {
      countGoes(`${path}?${query}`, stop.signal).then(
        (preview) => setFound({ query, preview }),
        () => {},
      );
    }, 250);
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

function Last({ slug, path, repo, preview, onBack, onClose }: CleanUpDialogProps & Chosen & { onBack: () => void }) {
  const name = repo || slug;
  const zone = useZone();
  const { send } = useChange();
  return (
    <LastStep
      title={`Delete ${count(preview.items, preview.kind === "logs" ? "log" : "artifact")} of ${name} for good?`}
      name={name}
      action="Delete them for good"
      onBack={onBack}
      onClose={onClose}
      onConfirm={async (proof) => {
        const body = { kind: preview.kind, repo: repo || undefined, before_ms: preview.before_ms, proof };
        const result = await send<{ starts_ms: number }>("clean", path, { body }, ({ starts_ms }) => `The ${preview.kind} of ${name} are deleted from ${timeOfDay(starts_ms, zone)} on. Until then it can be called off.`);
        if (result.ok) return null;
        const { status, code } = result.error;
        return status === 409 && code === "conflict" ? `${slug} has too many clean-ups that have not ended. Wait for one, or call one off.` : result.error;
      }}
    >
      {inRuns(preview)}
      {repo ? "" : ", of all its repositories"}. Nobody can bring them back. It begins in ten minutes; until then it can be called off here.
      {preview.kind === "artifacts" ? " Their space comes free a day later." : ""}
    </LastStep>
  );
}
