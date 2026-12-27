"use client";
import { useState } from "react";
import type { Settings } from "@/api/administration";
import { FormRow } from "@/components/form/form-row";
import { SaveBar } from "@/components/form/save-bar";
import { useChange, why } from "@/components/form/use-change";
import { type Problems, useForm } from "@/components/form/use-form";
import { InputGroup, InputGroupInput } from "@/components/ui/input-group";
import { NativeSelect } from "@/components/ui/native-select";
import { days, shown } from "@/lib/amounts";
import { bytes } from "@/lib/format";
import { type AllTyped, type AmountRow, readRows, refusedField, type Typed, typedOf, valueOf } from "./settings";

export const SETTINGS = "/api/v1/admin/settings";

/** Numbers of the deployment, saved together. Only what changed is sent, so that two administrators do not undo each other. */
export function AmountsForm({ label, action, rows, of }: { label: string; action: string; rows: AmountRow[]; of: Settings }) {
  const { busy, send } = useChange();
  const start: AllTyped = Object.fromEntries(rows.map((row) => [row.key, typedOf(row, of)]));
  const [typed, setTyped] = useState(start);
  const { patch, problems: wrong, deletes } = readRows(rows, typed, of);
  const { form, problems, setProblems } = useForm(async (): Promise<Problems | void> => {
    if (Object.keys(wrong).length) return wrong;
    if (!patch) return;
    const result = await send("save", SETTINGS, { method: "PATCH", body: patch }, "Saved. It holds from now on.");
    if (result.ok) return;
    const field = refusedField(result.error.message);
    return { [field && start[field] ? field : "form"]: why(result.error) };
  });
  const changed = patch !== null || Object.keys(wrong).length > 0;
  const set = (key: string, part: Partial<Typed>) => setTyped((was) => ({ ...was, [key]: { ...was[key]!, ...part } }));

  return (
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
          <FormRow key={row.key} label={row.label} hint={row.hint} applies={row.quota || standard === null || !text.trim() ? null : `Usually ${shown(standard, row.unit)}${row.after === "%" ? "%" : row.after ? ` ${row.after}` : ""}.`} error={problems[row.key]}>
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
        effect={deletes.length ? `${deletes.map(({ what, ms }, i) => `${i ? what.toLowerCase() : what} older than ${days(ms)}`).join(" and ")} are deleted for good within minutes, wherever no other limit is set.` : undefined}
        problem={problems.form}
        onDiscard={() => {
          setTyped(start);
          setProblems({});
        }}
      />
    </form>
  );
}
