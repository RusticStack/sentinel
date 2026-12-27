"use client";
import { type ReactNode, useEffect, useState } from "react";
import { CheckIcon } from "@/components/ui/icons";
import { Button } from "@/components/ui/button";
import { toast } from "@/components/form/messages";

/** Copies a text, or one that is only read when it is asked for. */
export function CopyButton({ text, children, ...look }: { text: string | (() => Promise<string>); children: ReactNode } & Pick<React.ComponentProps<typeof Button>, "variant" | "size" | "className">) {
  const [copied, setCopied] = useState(0);
  useEffect(() => {
    if (!copied) return;
    const timer = setTimeout(() => setCopied(0), 2000);
    return () => clearTimeout(timer);
  }, [copied]);

  async function copy() {
    if (!navigator.clipboard) return toast("failed", "The browser allows copying only over HTTPS.");
    try {
      if (typeof text === "string") await navigator.clipboard.writeText(text);
      // The browser has to see the press and the copy together, so it gets a promise and not what comes of it.
      else await navigator.clipboard.write([new ClipboardItem({ "text/plain": text().then((said) => new Blob([said], { type: "text/plain" })) })]);
      setCopied((n) => n + 1);
    } catch (error) {
      toast("failed", error instanceof Error && error.name !== "NotAllowedError" ? `Nothing was copied. ${error.message}` : "The browser did not allow copying.");
    }
  }

  return (
    <>
      <Button onClick={copy} {...look}>
        {/* Both words are there, so that the button keeps its width. */}
        <span className="grid place-items-center">
          <span className={`col-start-1 row-start-1 ${copied ? "invisible" : ""}`}>{children}</span>
          {copied ? (
            <span className="col-start-1 row-start-1 inline-flex items-center gap-1.5">
              <CheckIcon className="size-3.5" />
              <span className="max-[20rem]:sr-only">Copied</span>
            </span>
          ) : null}
        </span>
      </Button>
      {/* Beside the button: an open dialog leaves what is announced reachable, and with it the button around it, without its name. */}
      <span role="status" className="sr-only">
        {copied ? "Copied" : null}
      </span>
    </>
  );
}
