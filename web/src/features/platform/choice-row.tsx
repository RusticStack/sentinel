"use client";
import { type ReactNode, useId } from "react";
import type { Choice } from "@/components/form/choices";
import { Radio } from "@/components/ui/checkbox";

/** A setting with a few answers, all of them in sight: the question on the left, as in `FormRow`, the answers on the right. */
export function ChoiceRow({ label, hint, name, options, chosen, onChoose }: { label: string; hint?: ReactNode; name: string; options: Choice[]; chosen: string; onChoose: (value: string) => void }) {
  const id = useId();
  return (
    <div role="radiogroup" aria-labelledby={id} aria-describedby={hint ? `${id}-hint` : undefined} className="grid gap-x-8 gap-y-2.5 border-t px-(--gutter) py-3 md:grid-cols-[260px_minmax(0,1fr)]">
      <div className="min-w-0 md:pt-1.5">
        <p id={id} className="font-medium">
          {label}
        </p>
        {hint ? (
          <p id={`${id}-hint`} className="mt-0.5 text-xs text-muted-foreground">
            {hint}
          </p>
        ) : null}
      </div>
      <div className="-mx-2 flex min-w-0 flex-col">
        {options.map((option) => (
          <label key={option.value} className="flex cursor-pointer items-start gap-2.5 rounded-md px-2 py-1.5 transition-colors hover:bg-muted">
            <Radio name={name} value={option.value} checked={chosen === option.value} onChange={() => onChoose(option.value)} className="mt-0.5" />
            <span className="min-w-0">
              <span className="block">{option.label}</span>
              {option.hint ? <span className="block max-w-[60ch] text-xs text-muted-foreground">{option.hint}</span> : null}
            </span>
          </label>
        ))}
      </div>
    </div>
  );
}
