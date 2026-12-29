"use client";
import { createContext, type ReactNode, use, useCallback, useMemo, useRef, useState } from "react";
import type { Change } from "@/api/browser";
import type { Loaded } from "@/api/loaded";
import { Field } from "@/components/form/field";
import { toast } from "@/components/form/messages";
import { type Done, useChange, why } from "@/components/form/use-change";
import { ShieldIcon } from "@/components/ui/icons";
import { Input } from "@/components/ui/input";

interface Outside {
  slug: string;
  /** The reader administers the platform, but not this organization. */
  needed: boolean;
  reason: string;
  write: (reason: string) => void;
  /** Takes the reader to the field that came last: a dialog's before the page's. */
  ask: () => void;
  register: (input: HTMLInputElement) => () => void;
}

const Context = createContext<Outside | null>(null);

/** Keeps the reason while a platform administrator goes through one organization's pages. */
export function ReasonKeeper({ slug, needed, children }: { slug: string; needed: boolean; children: ReactNode }) {
  const [reason, write] = useState("");
  const inputs = useRef<HTMLInputElement[]>([]);
  const value = useMemo<Outside>(
    () => ({
      slug,
      needed,
      reason,
      write,
      ask: () => inputs.current.at(-1)?.focus(),
      register: (input) => {
        inputs.current.push(input);
        return () => {
          inputs.current = inputs.current.filter((each) => each !== input);
        };
      },
    }),
    [slug, needed, reason],
  );
  return <Context value={value}>{children}</Context>;
}

function ReasonInput({ outside, hint }: { outside: Outside; hint?: string }) {
  return (
    <Field label="Your reason" hint={hint}>
      {(wiring) => <Input {...wiring} ref={(input) => (input ? outside.register(input) : undefined)} name="reason" autoComplete="off" maxLength={100} value={outside.reason} onChange={(event) => outside.write(event.target.value)} />}
    </Field>
  );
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
        <ReasonInput outside={outside} />
      </div>
    </div>
  );
}

/** The same question inside a dialog, which covers the page's. */
export function ReasonQuestion() {
  const outside = use(Context);
  return outside?.needed ? <ReasonInput outside={outside} hint={`You are not an administrator of ${outside.slug}, so the audit keeps why you did this.`} /> : null;
}

/** `useChange` for changes to an organization's people and access: it adds the reason where one is due. */
export function useAccessChange() {
  const outside = use(Context);
  const { busy, send: plain, sendEach: plainEach } = useChange();
  const send = useCallback(
    async <T,>(key: string, path: string, options: Change, done?: Done): Promise<Loaded<T>> => {
      if (!outside?.needed) return plain<T>(key, path, options, done);
      const reason = outside.reason.trim();
      if (!reason) {
        outside.ask();
        return { ok: false, error: { status: 0, code: "declined", message: "Give your reason first." } };
      }
      return plain<T>(key, path, { ...options, body: { ...(options.body as object | undefined), reason } }, done);
    },
    [outside, plain],
  );
  const sendEach = useCallback<typeof plainEach>(
    async (key, all) => {
      if (!outside?.needed) return plainEach(key, all);
      const reason = outside.reason.trim();
      if (!reason) {
        outside.ask();
        return { made: 0, fault: { status: 0, code: "declined", message: "Give your reason first." } };
      }
      return plainEach(key, all.map((steps) => steps.map((step) => ({ ...step, options: { ...step.options, body: { ...(step.options.body as object | undefined), reason } } }))));
    },
    [outside, plainEach],
  );
  const press = useCallback(
    async (key: string, path: string, options: Change, done: Done, undone: string) => {
      const result = await send(key, path, options, done);
      if (!result.ok) toast("failed", `${undone} ${why(result.error)}`);
      return result.ok;
    },
    [send],
  );
  return { busy, send, press, sendEach };
}
