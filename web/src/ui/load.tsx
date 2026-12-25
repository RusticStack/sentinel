import type { ReactNode } from "react";
import type { Fault, Loaded } from "@/api/loaded";
import { Retry } from "./retry";

/** What a read brought, or why it brought nothing. There is no way to render the value and forget the failure. */
export function Load<T>({
  of,
  what,
  onRetry,
  children,
}: {
  of: Loaded<T>;
  /** Names the thing in the failure: "the artifacts". */
  what: string;
  onRetry?: () => void;
  children: (value: T) => ReactNode;
}) {
  return of.ok ? children(of.value) : <Problem fault={of.error} what={what} onRetry={onRetry} />;
}

export function Problem({ fault, what, onRetry }: { fault: Fault; what: string; onRetry?: () => void }) {
  return (
    <div className="flex flex-wrap items-center gap-x-4 gap-y-2 rounded-panel border border-edge bg-surface px-4 py-3">
      <p className="min-w-0 flex-1 basis-64">
        <strong className="font-semibold">Could not read {what}.</strong> {sentence(fault.message)}
      </p>
      {fault.status === 403 ? null : <Retry onRetry={onRetry} />}
    </div>
  );
}

export const sentence = (text: string) => `${text.charAt(0).toUpperCase()}${text.slice(1)}${/[.!?]$/.test(text) ? "" : "."}`;

/** Holds the place of something still being read, at about its final height. */
export function Skeleton({ className, label }: { className: string; label: string }) {
  return (
    <div role="status" className={`rounded-panel bg-surface motion-safe:animate-pulse ${className}`}>
      <span className="sr-only">{label}</span>
    </div>
  );
}
