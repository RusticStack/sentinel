"use client";
import { useState } from "react";
import type { PlatformSettings } from "@/api/administration";
import { SaveBar } from "@/components/form/save-bar";
import { useChange, why } from "@/components/form/use-change";
import { useForm } from "@/components/form/use-form";
import { SETTINGS } from "./amounts-form";
import { ChoiceRow } from "./choice-row";

export function PlacementForm({ order }: { order: PlatformSettings["placement_order"] }) {
  const { busy, send } = useChange();
  const [now, setNow] = useState<string>(order);
  const { form, problems, setProblems } = useForm(async () => {
    const result = await send("order", SETTINGS, { method: "PATCH", body: { placement_order: now } }, "Saved. The next job is placed this way.");
    if (!result.ok) return { form: why(result.error) };
  });
  return (
    <form {...form} aria-label="Placement">
      <ChoiceRow
        label="Which worker gets a job"
        hint="Among those that fit it and have room."
        name="placement_order"
        chosen={now}
        onChoose={setNow}
        options={[
          { value: "fastest", label: "The one expected to finish first", hint: "Counts how fast each machine was, and which caches it holds." },
          { value: "priority", label: "The one with the highest priority", hint: "Each worker's priority is set on its own page." },
        ]}
      />
      <SaveBar
        action="Save placement"
        changed={now !== order}
        busy={busy === "order"}
        problem={problems.form}
        onDiscard={() => {
          setNow(order);
          setProblems({});
        }}
      />
    </form>
  );
}
