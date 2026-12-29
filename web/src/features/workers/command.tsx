"use client";
import type { ReactNode } from "react";
import { CopyButton } from "@/components/run/copy-button";

export const Address = ({ children }: { children: ReactNode }) => <code className="font-mono text-xs break-all text-foreground">{children}</code>;

/** A command, in which a line does not end after the dashes of an option: they would read as an argument of their own. */
export const Options = ({ text }: { text: string }) =>
  text.split(/(\B--[a-z-]+)/).map((part, i) => (i % 2 ? <span key={i} className="whitespace-nowrap">{part}</span> : part));

/** One line to run on a machine. */
export const Command = ({ text }: { text: string }) => (
  <span className="mt-1.5 flex flex-wrap items-center gap-x-2 gap-y-1">
    <code className="rounded-sm bg-well px-2 py-1 font-mono text-xs [overflow-wrap:anywhere] text-foreground"><Options text={text} /></code>
    <CopyButton text={text} size="sm" variant="ghost" className="max-sm:-ml-2.5">
      Copy
    </CopyButton>
  </span>
);
