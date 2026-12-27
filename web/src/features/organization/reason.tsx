"use client";
import { createContext, type ReactNode, use, useCallback, useMemo, useRef, useState } from "react";
import type { Change } from "@/api/browser";
import type { Loaded } from "@/api/loaded";
import { Field } from "@/components/form/field";
import { toast } from "@/components/form/messages";
import { useChange, why } from "@/components/form/use-change";
import { ShieldIcon } from "@/components/ui/icons";
import { Input } from "@/components/ui/input";

interface Outside {
  slug: string;
  /** The reader administers the platform, but not this organization. */
  needed: boolean;
  read: () => string;
  write: (reason: string) => void;
  ask: () => void;
  register: (input: HTMLInputElement | null) => void;
}

const Context = createContext<Outside | null>(null);

/** Keeps the reason while a platform administrator goes through one organization's pages. */
export function ReasonKeeper({ slug, needed, children }: { slug: string; needed: boolean; children: ReactNode }) {
  const reason = useRef("");
  const input = useRef<HTMLInputElement | null>(null);
  const value = useMemo<Outside>(
    () => ({
      slug,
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
    [slug, needed],
  );
  return <Context value={value}>{children}</Context>;
}

/** Shown above changes to who may do what, which an outsider makes with a reason that the audit keeps. */
export function ReasonField() {
  const outside = use(Context);
  if (!outside?.needed) return null;
  return (
    <div className="flex items-start gap-2.5 border-t bg-warn-tint px-(--gutter) py-3">
      <ShieldIcon className="mt-0.5 size-4 shrink-0 text-warn" />
      <div className="grid min-w-0 flex-1 gap-x-8 gap-y-3 lg:grid-cols-[minmax(0,1fr)_minmax(0,24rem)]">
        <div className="max-w-[72ch]">
          <p className="font-medium">You administer the platform, not {outside.slug}</p>
          <p className="text-muted-foreground">Every change here needs your reason, which the audit keeps, and a fresh proof that it is you.</p>
        </div>
        <Field label="Your reason">
          {(wiring) => (
            <Input {...wiring} ref={outside.register} name="reason" autoComplete="off" maxLength={100} defaultValue={outside.read()} onChange={(event) => outside.write(event.target.value)} />
          )}
        </Field>
      </div>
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
