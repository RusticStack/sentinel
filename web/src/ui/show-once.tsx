"use client";
import { useState } from "react";
import { Button } from "./button";
import { Checkbox } from "./choices";
import { Dialog } from "./dialog";
import { useForm } from "./form";

/** Secrets that the controller tells once. They are only in this dialog, and it stays until the person has them. */
export function ShowOnce({ title, lead, secrets, file, onDone }: { title: string; lead: string; secrets: string[]; file: string; onDone: () => void }) {
  const [said, setSaid] = useState("");
  const { form, problems } = useForm(({ saved }) => (saved ? onDone() : { saved: "Save them first. You cannot see them again." }));
  const text = `${secrets.join("\n")}\n`;

  function download() {
    const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
    const link = Object.assign(document.createElement("a"), { href: url, download: file });
    link.click();
    // The browser reads the address after the click returns.
    setTimeout(() => URL.revokeObjectURL(url), 60_000);
    setSaid(`Saved as ${file}.`);
  }

  return (
    <Dialog title={title} stay>
      <p className="mt-2 text-quiet">{lead}</p>
      <ul className={`mt-4 gap-x-6 gap-y-1 rounded-panel bg-surface px-4 py-3 font-mono select-all ${secrets.length > 1 ? "grid grid-cols-2" : ""}`}>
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
              () => setSaid("The browser refused. Select and copy them."),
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
      <form {...form} className="mt-5 flex flex-wrap items-center justify-between gap-3">
        <Checkbox name="saved" label="I have saved them somewhere safe" error={problems.saved} />
        <Button type="submit" look="primary" className="ml-auto">
          Done
        </Button>
      </form>
    </Dialog>
  );
}
