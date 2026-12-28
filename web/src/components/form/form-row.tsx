import { type ReactNode, useId } from "react";
import type { Wiring } from "./field";

interface FormRowProps {
  label: string;
  /** What the setting does. */
  hint?: ReactNode;
  /** What applies now, under the control: "The platform allows up to 200 GiB". */
  applies?: ReactNode;
  error?: ReactNode;
  children: (wiring: Wiring) => ReactNode;
}

/** One setting: what it is on the left, its control on the right, a hairline to the next. */
export function FormRow({ label, hint, applies, error, children }: FormRowProps) {
  const id = useId();
  const described = [error && `${id}-error`, applies && `${id}-applies`, hint && `${id}-hint`].filter(Boolean).join(" ");
  return (
    <div className="grid gap-x-8 gap-y-2.5 border-t px-(--gutter) py-3 md:grid-cols-[260px_minmax(0,1fr)]">
      <div className="min-w-0 md:pt-1.5">
        <label htmlFor={id} className="font-medium">
          {label}
        </label>
        {hint ? (
          <p id={`${id}-hint`} className="mt-0.5 text-xs text-muted-foreground">
            {hint}
          </p>
        ) : null}
      </div>
      <div className="min-w-0">
        <div className="flex min-h-8 flex-wrap items-center gap-2">{children({ id, "aria-describedby": described || undefined, "aria-invalid": error ? true : undefined })}</div>
        {error ? (
          <p id={`${id}-error`} className="mt-1.5 text-xs text-fail">
            {error}
          </p>
        ) : null}
        {applies ? (
          <p id={`${id}-applies`} className="mt-1.5 text-xs text-muted-foreground">
            {applies}
          </p>
        ) : null}
      </div>
    </div>
  );
}
