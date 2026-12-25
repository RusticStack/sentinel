import type { ReactNode, Ref, SubmitEvent } from "react";

/** A form that shows its own errors, so the browser's bubbles stay out of it. */
export function Form({ ref, label, onSubmit, error, children }: { ref: Ref<HTMLFormElement>; label: string; onSubmit: (event: SubmitEvent<HTMLFormElement>) => void; /** What no single field can answer for. */ error?: string; children: ReactNode }) {
  return (
    <form ref={ref} aria-label={label} noValidate onSubmit={onSubmit} className="space-y-4">
      {children}
      <p role="alert" className="max-w-prose text-fail empty:hidden">
        {error}
      </p>
    </form>
  );
}

interface Option {
  value: string;
  label: string;
  hint?: string;
  /** A control that belongs to this choice. */
  more?: ReactNode;
}

/** One of a few choices, each with the words it needs. */
export function Choices({ legend, name, options, chosen, onChoose, error }: { legend: string; name: string; options: Option[]; chosen: string; onChoose?: (value: string) => void; error?: string }) {
  return (
    <fieldset>
      <legend className="mb-1 text-small font-semibold">{legend}</legend>
      <div className="space-y-1">
        {options.map(({ value, label, hint, more }) => (
          <div key={value} className="flex flex-wrap items-center gap-x-3 gap-y-1">
            <label className="flex min-h-8 items-start gap-2 py-1">
              <input
                type="radio"
                name={name}
                value={value}
                className="mt-1 size-4 shrink-0 accent-ink"
                {...(onChoose ? { checked: chosen === value, onChange: () => onChoose(value) } : { defaultChecked: chosen === value })}
              />
              <span>
                {label}
                {hint ? <span className="block text-small text-quiet">{hint}</span> : null}
              </span>
            </label>
            {more}
          </div>
        ))}
      </div>
      {error ? <p className="mt-1 text-small text-fail">{error}</p> : null}
    </fieldset>
  );
}

/** Any number of choices. */
export function Checks({ legend, name, options, checked, error, id }: { legend: string; name: string; options: Option[]; checked: string[]; error?: string; /** Unique on the page. */ id: string }) {
  return (
    <fieldset aria-describedby={error ? `${id}-error` : undefined}>
      <legend className="mb-1 text-small font-semibold">{legend}</legend>
      <div className="flex flex-wrap gap-x-6">
        {options.map(({ value, label, hint }) => (
          <label key={value} className="flex min-h-8 items-start gap-2 py-1">
            <input type="checkbox" name={name} value={value} defaultChecked={checked.includes(value)} className="mt-1 size-4 shrink-0 accent-ink" />
            <span>
              {label}
              {hint ? <span className="block text-small text-quiet">{hint}</span> : null}
            </span>
          </label>
        ))}
      </div>
      {error ? (
        <p id={`${id}-error`} className="mt-1 text-small text-fail">
          {error}
        </p>
      ) : null}
    </fieldset>
  );
}
