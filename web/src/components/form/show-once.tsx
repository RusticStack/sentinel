"use client";
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { CheckIcon, CopyIcon, DownloadIcon } from "@/components/ui/icons";

interface ShowOnceProps {
  /** One link or command, or a set of codes. */
  secrets: string[];
  /** What it is saved as. A link that is passed on needs no file. */
  file?: string;
  /** What the person says they did: "I have stored it". Only this goes on. */
  done: string;
  onDone: () => void;
}

/** What the controller tells once. It is on this page only, and stays until the person says that they have it. */
export function ShowOnce({ secrets, file, done, onDone }: ShowOnceProps) {
  const [said, setSaid] = useState<"" | "copied" | "refused" | "saved">("");
  const text = `${secrets.join("\n")}${secrets.length > 1 ? "\n" : ""}`;

  function download(name: string) {
    const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
    Object.assign(document.createElement("a"), { href: url, download: name }).click();
    // The browser reads the address after the click returns.
    setTimeout(() => URL.revokeObjectURL(url), 60_000);
    setSaid("saved");
  }

  return (
    <div className="flex flex-col gap-4">
      <ul className={`rounded-md border bg-well px-3 py-2.5 font-mono text-xs leading-5 select-all ${secrets.length > 1 && secrets.every(({ length }) => length <= 24) ? "grid grid-cols-2 gap-x-6" : ""}`}>
        {secrets.map((secret) => (
          <li key={secret} className="break-all whitespace-pre-wrap">
            {secret}
          </li>
        ))}
      </ul>
      <div className="flex flex-wrap items-center gap-2">
        <Button
          onClick={() =>
            navigator.clipboard.writeText(text).then(
              () => setSaid("copied"),
              () => setSaid("refused"),
            )
          }
        >
          {said === "copied" ? <CheckIcon /> : <CopyIcon />}
          Copy
        </Button>
        {file ? (
          <Button onClick={() => download(file)}>
            {said === "saved" ? <CheckIcon /> : <DownloadIcon />}
            Download
          </Button>
        ) : null}
        <p role="status" className="text-xs text-muted-foreground">
          {said === "copied" ? "Copied." : said === "saved" ? `Saved as ${file}.` : said === "refused" ? "The browser did not allow copying. Select it instead." : ""}
        </p>
        <Button variant="primary" className="ml-auto max-sm:mt-2 max-sm:w-full" onClick={onDone}>
          {done}
        </Button>
      </div>
    </div>
  );
}
