"use client";
import { useState } from "react";
import type { Updates } from "@/api/administration";
import { FormRow } from "@/components/form/form-row";
import { SaveBar } from "@/components/form/save-bar";
import { useChange, why } from "@/components/form/use-change";
import { useForm } from "@/components/form/use-form";
import { NativeSelect } from "@/components/ui/native-select";
import { SETTINGS } from "./amounts-form";
import { ChoiceRow } from "./choice-row";

const HOURS = Array.from({ length: 24 }, (_, hour) => hour);
const clock = (hour: number) => `${String(hour).padStart(2, "0")}:00`;

export function UpdateModeForm({ of }: { of: Updates }) {
  const { busy, send } = useChange();
  const start = { mode: of.mode, from_hour: of.from_hour, to_hour: of.to_hour };
  const [now, setNow] = useState(start);
  const { form, problems, setProblems } = useForm(async () => {
    const result = await send("updates", SETTINGS, { method: "PATCH", body: { updates: now.mode === "auto" ? now : { mode: now.mode } } }, "Saved. It holds from now on.");
    if (!result.ok) return { form: why(result.error) };
  });
  const hour = (name: "from_hour" | "to_hour", label: string) => (
    <NativeSelect name={name} aria-label={label} value={now[name]} onChange={(event) => setNow({ ...now, [name]: Number(event.target.value) })} className="w-28">
      {HOURS.map((each) => (
        <option key={each} value={each}>
          {clock(each)}
        </option>
      ))}
    </NativeSelect>
  );
  return (
    <form {...form} aria-label="New releases">
      <ChoiceRow
        label="When there is a new release"
        hint="GitHub is asked every six hours. The request says nothing about this installation."
        name="mode"
        chosen={now.mode}
        onChoose={(mode) => setNow({ ...now, mode: mode as Updates["mode"] })}
        options={[
          { value: "tell", label: "Say so", hint: "Here and on the overview, to administrators of the platform. Somebody presses the button." },
          { value: "auto", label: "Install it by itself", hint: "Once it is a day old, in the hours below, and not while a backup is made. Never one that did not come up here." },
          { value: "off", label: "Do not look", hint: "GitHub is not asked. Root on the controller's machine can still update." },
        ]}
      />
      {now.mode === "auto" ? (
        <FormRow label="Between" hint={of.clock ? `In the time of the controller's machine, where it is ${of.clock}.` : "In the time of the controller's machine."} applies={now.from_hour === now.to_hour ? "At any hour." : null}>
          {(wiring) => (
            <span {...wiring} role="group" aria-label="Hours for updates" className="flex items-center gap-2">
              {hour("from_hour", "From")} and {hour("to_hour", "To")}
            </span>
          )}
        </FormRow>
      ) : null}
      <SaveBar
        action="Save"
        changed={now.mode !== start.mode || (now.mode === "auto" && (now.from_hour !== start.from_hour || now.to_hour !== start.to_hour))}
        busy={busy === "updates"}
        problem={problems.form}
        onDiscard={() => {
          setNow(start);
          setProblems({});
        }}
      />
    </form>
  );
}
