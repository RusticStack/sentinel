import type { ReactNode } from "react";
import { Radio } from "@/components/ui/checkbox";

export interface Choice {
  value: string;
  label: string;
  hint?: string;
}

interface ChoicesProps {
  legend: string;
  name: string;
  options: Choice[];
  chosen: string;
  onChoose?: (value: string) => void;
  error?: ReactNode;
}

/** One of a few choices, each with the words it needs. The whole row is the target. */
export function Choices({ legend, name, options, chosen, onChoose, error }: ChoicesProps) {
  return (
    <fieldset>
      <legend className="mb-1.5 font-medium">{legend}</legend>
      <div className="divide-y rounded-md border">
        {options.map(({ value, label, hint }) => (
          <label key={value} className="flex cursor-pointer items-start gap-2.5 px-3 py-2 transition-colors first:rounded-t-md last:rounded-b-md hover:bg-muted has-checked:bg-accent">
            <Radio name={name} value={value} className="mt-0.5" {...(onChoose ? { checked: chosen === value, onChange: () => onChoose(value) } : { defaultChecked: chosen === value })} />
            <span className="min-w-0">
              <span className="block">{label}</span>
              {hint ? <span className="block text-xs text-muted-foreground">{hint}</span> : null}
            </span>
          </label>
        ))}
      </div>
      {error ? <p className="mt-1.5 text-xs text-fail">{error}</p> : null}
    </fieldset>
  );
}
