"use client";
import { CopyButton } from "@/components/run/copy-button";

/** One line to run on a machine. */
export const Command = ({ text }: { text: string }) => (
  <span className="mt-1.5 flex flex-wrap items-center gap-2">
    <code className="rounded-sm bg-well px-2 py-1 font-mono text-xs break-all text-foreground">{text}</code>
    <CopyButton text={text} size="sm" variant="ghost">
      Copy
    </CopyButton>
  </span>
);
