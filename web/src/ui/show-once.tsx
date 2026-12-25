"use client";
import { useEffect, useRef, useState } from "react";
import { Button } from "./button";

/** Secrets that the controller tells once. They are only in this dialog, and it stays until the person has them. */
export function ShowOnce({ title, lead, secrets, file, onDone }: { title: string; lead: string; secrets: string[]; file: string; onDone: () => void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [said, setSaid] = useState("");
  const [saved, setSaved] = useState(false);
  const [asked, setAsked] = useState(false);
  const text = `${secrets.join("\n")}\n`;
  useEffect(() => dialog.current?.showModal(), []);

  function download() {
    const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
    Object.assign(document.createElement("a"), { href: url, download: file }).click();
    // The browser reads the address after the click returns.
    setTimeout(() => URL.revokeObjectURL(url), 60_000);
    setSaid(`Saved as ${file}.`);
  }

  return (
    <dialog
      ref={dialog}
      onCancel={(event) => event.preventDefault()}
      // A second Escape closes the dialog whatever `cancel` says.
      onClose={() => (saved ? onDone() : dialog.current?.showModal())}
      aria-labelledby="show-once-title"
      className="m-auto w-[min(30rem,calc(100%-2rem))] rounded-panel border border-edge bg-ground p-5 text-ink"
    >
      <h2 id="show-once-title" className="text-lead">
        {title}
      </h2>
      <p className="mt-2 text-quiet">{lead}</p>
      <ul className="mt-4 space-y-1 rounded-panel bg-surface px-4 py-3 font-mono text-small select-all">
        {secrets.map((secret) => (
          <li key={secret} className="break-all">
            {secret}
          </li>
        ))}
      </ul>
      <div className="mt-3 flex flex-wrap items-center gap-3">
        <Button
          onClick={() =>
            navigator.clipboard.writeText(text).then(
              () => setSaid("Copied."),
              () => setSaid("The browser refused. Select and copy it."),
            )
          }
        >
          Copy
        </Button>
        <Button onClick={download}>Download</Button>
        <p role="status" className="text-small text-quiet">
          {said}
        </p>
      </div>
      <div className="mt-5 flex flex-wrap items-center justify-between gap-3">
        <label className="flex min-h-8 items-start gap-3 py-1">
          <input type="checkbox" checked={saved} onChange={(event) => setSaved(event.target.checked)} aria-invalid={asked && !saved ? true : undefined} className="mt-1 size-4 shrink-0 accent-ink" />
          <span className="font-semibold">I have saved them somewhere safe</span>
        </label>
        <Button look="primary" className="ml-auto" onClick={() => (saved ? dialog.current?.close() : setAsked(true))}>
          Done
        </Button>
        <p role="alert" className="w-full text-fail empty:hidden">
          {asked && !saved ? "Save them first. You cannot see them again." : null}
        </p>
      </div>
    </dialog>
  );
}
