import type { ReactNode } from "react";

/** One of a few, each with a line that says what it means. */
export function Choices<T extends string>({
  name,
  legend,
  options,
  value,
  onChange,
}: {
  name: string;
  legend: string;
  options: { value: T; label: string; description: ReactNode }[];
  value: T;
  onChange: (value: T) => void;
}) {
  return (
    <fieldset>
      <legend className="mb-1 text-small font-semibold">{legend}</legend>
      <div className="divide-y divide-line rounded-panel border border-edge">
        {options.map((option) => (
          <label key={option.value} className="flex cursor-pointer items-start gap-3 px-3 py-2.5 has-checked:bg-surface has-focus-visible:outline-2 has-focus-visible:outline-ink">
            <input
              type="radio"
              name={name}
              value={option.value}
              checked={value === option.value}
              onChange={() => onChange(option.value)}
              className="mt-1 size-4 shrink-0 accent-ink outline-none"
            />
            <span className="min-w-0">
              <span className="block font-semibold">{option.label}</span>
              <span className="block text-small text-quiet">{option.description}</span>
            </span>
          </label>
        ))}
      </div>
    </fieldset>
  );
}

export function Checkbox({ name, label, description, error }: { name: string; label: string; description?: ReactNode; error?: ReactNode }) {
  return (
    <label className="flex cursor-pointer items-start gap-3">
      <input type="checkbox" name={name} aria-invalid={error ? true : undefined} className="mt-1 size-4 shrink-0 accent-ink" />
      <span className="min-w-0">
        <span className="block font-semibold">{label}</span>
        {error ? <span className="block text-small text-fail">{error}</span> : null}
        {description ? <span className="block text-small text-quiet">{description}</span> : null}
      </span>
    </label>
  );
}
