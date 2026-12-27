import { type ReactNode, useId } from "react";
import { Label } from "@/components/ui/label";
import { cn } from "@/lib/utils";

export interface Wiring {
  id: string;
  "aria-describedby"?: string;
  "aria-invalid"?: true;
}

interface FieldProps {
  label: string;
  hint?: ReactNode;
  error?: ReactNode;
  /** A link beside the label, reached after the control. */
  aside?: ReactNode;
  className?: string;
  children: (wiring: Wiring) => ReactNode;
}

/** A labelled control whose hint and error reach assistive technology because the control cannot be built without them. */
export function Field({ label, hint, error, aside, className, children }: FieldProps) {
  const id = useId();
  const described = [error && `${id}-error`, hint && `${id}-hint`].filter(Boolean).join(" ");
  return (
    <div className={cn("grid grid-cols-[minmax(0,1fr)_auto] items-baseline gap-x-3", className)}>
      <Label htmlFor={id}>{label}</Label>
      <div className="col-span-2 mt-1.5">{children({ id, "aria-describedby": described || undefined, "aria-invalid": error ? true : undefined })}</div>
      {aside ? <div className="col-start-2 row-start-1 text-xs">{aside}</div> : null}
      {error ? (
        <p id={`${id}-error`} className="col-span-2 mt-1.5 text-xs text-fail">
          {error}
        </p>
      ) : null}
      {hint ? (
        <div id={`${id}-hint`} className="col-span-2 mt-1.5 text-xs text-muted-foreground">
          {hint}
        </div>
      ) : null}
    </div>
  );
}
