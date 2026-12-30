"use client";
import { useState } from "react";
import type { Settings } from "@/api/administration";
import type { Proof } from "@/components/form/last-step";
import { FormRow } from "@/components/form/form-row";
import { SaveBar } from "@/components/form/save-bar";
import { useChange, why } from "@/components/form/use-change";
import { type Problems, useForm } from "@/components/form/use-form";
import { InputGroup, InputGroupInput } from "@/components/ui/input-group";
import { NativeSelect } from "@/components/ui/native-select";
import { days, shown } from "@/lib/amounts";
import { bytes, timeOfDay } from "@/lib/format";
import { later } from "@/lib/later";
import { useZone } from "@/lib/zone";
import { type AllTyped, type AmountRow, inWords, readRows, refusedField, rowOf, type Typed, typedOf, valueOf } from "./settings";

const FewerDialog = later(() => import("./fewer-dialog"));
const ShorterDialog = later(() => import("@/features/storage/shorter-dialog"));

export const SETTINGS = "/api/v1/admin/settings";

/** Numbers of the deployment, saved together. Only what changed is sent, so that two administrators do not undo each other. */
export function AmountsForm({ label, action, rows: all, of }: { label: string; action: string; rows: AmountRow[]; of: Settings }) {
  const { busy, send } = useChange();
  const rows = all.map((row) => rowOf(row, of));
  const start: AllTyped = Object.fromEntries(rows.map((row) => [row.key, typedOf(row, of)]));
  const [edits, setEdits] = useState<AllTyped>({});
  const [asking, setAsking] = useState(false);
  const zone = useZone();
  // What is confirmed and still waits changes nothing in the values, only in what waits.
  const shows = JSON.stringify([start, of.waiting]);
  const [sent, setSent] = useState<{ start: string; edits: AllTyped } | null>(null);
  // The new values arrive a moment after they are saved. What was typed since then stays.
  if (sent && sent.start !== shows) {
    setSent(null);
    setEdits(Object.fromEntries(Object.entries(edits).filter(([key, edit]) => edit !== sent.edits[key])));
  }
  const typed: AllTyped = { ...start, ...edits };
  const { patch, problems: wrong, deletes, fewer } = readRows(rows, typed, of);
  const { form, problems, setProblems } = useForm(async (): Promise<Problems | void> => {
    if (Object.keys(wrong).length) return wrong;
    if (!patch) return;
    if (deletes.length || fewer !== null) return setAsking(true);
    const result = await save();
    if (result.ok) return;
    const field = refusedField(result.error.message);
    return { [field && start[field] ? field : "form"]: why(result.error) };
  });
  const save = async (proof?: Proof) => {
    const result = await send<Settings>("save", SETTINGS, { method: "PATCH", body: { ...patch, proof } }, ({ waiting }) =>
      deletes.length && waiting[0] ? `Saved. What is too old goes from ${timeOfDay(waiting[0].starts_ms, zone)} on. Until then it can be called off.` : "Saved. It holds from now on.",
    );
    if (result.ok) setSent({ start: shows, edits });
    return result;
  };
  const confirm = async (proof: Proof) => {
    const result = await save(proof);
    return result.ok ? null : result.error;
  };
  const changed = patch !== null || Object.keys(wrong).length > 0;
  const set = (key: string, part: Partial<Typed>) => setEdits((was) => ({ ...was, [key]: { ...(was[key] ?? start[key]!), ...part } }));

  return (
    <>
    <form {...form} aria-label={label}>
      {rows.map((row) => {
        const { choice, text } = typed[row.key]!;
        const standard = valueOf(of.defaults, row.key);
        const sized = row.quota === "sized" ? of.sized[row.key === "storage.tenant_quota_bytes" ? "tenant_quota_bytes" : "personal_quota_bytes"] : null;
        const field = (wiring: object) => (
          <InputGroup className="w-32!">
            <InputGroupInput {...wiring} name={row.key} inputMode={row.whole ? "numeric" : "decimal"} autoComplete="off" placeholder={standard ? shown(standard, row.unit) : undefined} value={text} onChange={(event) => set(row.key, { text: event.target.value })} />
            {row.after}
          </InputGroup>
        );
        return (
          <FormRow key={row.key} label={row.label} hint={row.hint} applies={row.quota || standard === null || !text.trim() ? null : `Without a value: ${inWords(row, standard)}.`} error={problems[row.key]}>
            {(wiring) =>
              row.quota ? (
                <>
                  <NativeSelect {...wiring} name={choice === "own" ? undefined : row.key} value={choice} onChange={(event) => set(row.key, { choice: event.target.value as Typed["choice"] })} className="w-full sm:w-64">
                    {sized === null ? null : <option value="sized">{bytes(sized)}, by the size of the disk</option>}
                    <option value="none">No limit</option>
                    <option value="own">At most</option>
                  </NativeSelect>
                  {choice === "own" ? field({ "aria-label": `${row.label}, at most`, "aria-describedby": wiring["aria-describedby"], "aria-invalid": wiring["aria-invalid"] }) : null}
                </>
              ) : (
                field(wiring)
              )
            }
          </FormRow>
        );
      })}
      <SaveBar
        action={action}
        changed={changed}
        busy={busy === "save"}
        effect={deletes.length ? `${deletes.map(({ kind, ms }, i) => `${i ? kind : kind === "logs" ? "Logs" : "Artifacts"} older than ${days(ms)}`).join(" and ")} are deleted for good, ten minutes after you have confirmed it, wherever no other limit is set.` : fewer !== null ? "Older backups are deleted for good sooner than now, after you have confirmed it." : undefined}
        problem={problems.form}
        onDiscard={() => {
          setEdits({});
          setProblems({});
        }}
      />
    </form>
    {asking && fewer !== null ? <FewerDialog was={of.settings.backup} next={fewer} onConfirm={confirm} onClose={() => setAsking(false)} /> : null}
    {asking && deletes.length ? (
      <ShorterDialog
        path="/api/v1/admin/storage/shorter"
        subject="everybody"
        name="platform"
        everybody
        shortened={deletes.map(({ kind, ms }) => ({ kind, ms, secs: ms / 1000 }))}
        onConfirm={confirm}
        onClose={() => setAsking(false)}
      />
    ) : null}
    </>
  );
}
