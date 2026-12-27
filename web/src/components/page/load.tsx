import type { ReactNode } from "react";
import type { Fault, Loaded } from "@/api/loaded";
import { LockIcon, TriangleAlertIcon } from "@/components/ui/icons";
import { Retry } from "./retry";

interface Failing {
  /** Names the thing in the failure: "the artifacts". */
  what: string;
  /** Who may read it, for the reader who may not: "It takes the role administrator in acme." */
  needs?: string;
  /** Inside a form or a dialog, which has edges of its own. */
  inside?: boolean;
  onRetry?: () => void;
}

/** What a read brought, or why it brought nothing. There is no way to render the value and forget the failure. */
export function Load<T>({ of, children, ...failing }: Failing & { of: Loaded<T>; children: (value: T) => ReactNode }) {
  return of.ok ? children(of.value) : <Problem fault={of.error} {...failing} />;
}

/** Stands in the place of what could not be read. The rest of the page stays. */
export function Problem({ fault, what, needs, inside, onRetry }: Failing & { fault: Fault }) {
  const refused = fault.status === 403;
  const Icon = refused ? LockIcon : TriangleAlertIcon;
  return (
    <div className={`flex items-start gap-2.5 ${inside ? "" : "border-y px-(--gutter) py-4"}`}>
      <Icon className={`mt-0.5 size-4 shrink-0 ${refused ? "text-faint" : "text-warn"}`} />
      <div className="flex min-w-0 flex-1 flex-col items-start gap-3">
        <div className="max-w-[72ch]">
          <p className="font-medium">{refused ? "You may not see this." : `Could not read ${what}.`}</p>
          <p className="text-muted-foreground">{refused ? (needs ?? sentence(fault.message)) : sentence(fault.message)}</p>
        </div>
        {refused ? null : <Retry onRetry={onRetry} />}
      </div>
    </div>
  );
}

export const sentence = (text: string) => `${text.charAt(0).toUpperCase()}${text.slice(1)}${/[.!?]$/.test(text) ? "" : "."}`;
