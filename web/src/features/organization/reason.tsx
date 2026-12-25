"use client";
import { createContext, type ReactNode, use, useCallback, useMemo, useRef, useState } from "react";
import type { Change } from "@/api/browser";
import type { Loaded } from "@/api/loaded";
import { Field } from "@/ui/field";
import { useChange, why } from "@/ui/use-change";
import { toast } from "@/ui/toast";

interface Outside {
  /** The reader administers the platform, but not this organization. */
  needed: boolean;
  read: () => string;
  write: (reason: string) => void;
  ask: () => void;
  register: (input: HTMLInputElement | null) => void;
}

const Context = createContext<Outside | null>(null);

/** Keeps the reason while a platform administrator goes through one organization's pages. */
export function ReasonKeeper({ needed, children }: { needed: boolean; children: ReactNode }) {
  const reason = useRef("");
  const input = useRef<HTMLInputElement | null>(null);
  const value = useMemo<Outside>(
    () => ({
      needed,
      read: () => reason.current.trim(),
      write: (next) => {
        reason.current = next;
      },
      ask: () => input.current?.focus(),
      register: (next) => {
        input.current = next;
      },
    }),
    [needed],
  );
  return <Context value={value}>{children}</Context>;
}

/** Shown above changes to who may do what, which an outsider makes with a reason that the audit keeps. */
export function ReasonField() {
  const outside = use(Context);
  if (!outside?.needed) return null;
  return (
    <div className="mb-6 max-w-2xl rounded-panel bg-warn-wash px-4 py-3">
      <Field label="Your reason" hint="Kept in the audit with every change you make here.">
        {(wiring) => (
          <input {...wiring} ref={outside.register} name="reason" autoComplete="off" maxLength={100} defaultValue={outside.read()} onChange={(event) => outside.write(event.target.value)} className="field" />
        )}
      </Field>
      <p className="mt-2 text-small">You administer the platform, not this organization. That is why a change here needs a reason, and a fresh proof that it is you.</p>
    </div>
  );
}

/** `useChange` for changes to an organization's people and access: it adds the reason where one is due. */
export function useAccessChange() {
  const outside = use(Context);
  const { busy, send: plain } = useChange();
  const send = useCallback(
    async <T,>(key: string, path: string, options: Change, done?: string): Promise<Loaded<T>> => {
      if (!outside?.needed) return plain<T>(key, path, options, done);
      const reason = outside.read();
      if (!reason) {
        outside.ask();
        return { ok: false, error: { status: 0, code: "declined", message: "Give your reason at the top of the page first." } };
      }
      return plain<T>(key, path, { ...options, body: { ...(options.body as object | undefined), reason } }, done);
    },
    [outside, plain],
  );
  const press = useCallback(
    async (key: string, path: string, options: Change, done: string, undone: string) => {
      const result = await send(key, path, options, done);
      if (!result.ok) toast("failed", `${undone} ${why(result.error)}`);
      return result.ok;
    },
    [send],
  );
  return { busy, send, press };
}
