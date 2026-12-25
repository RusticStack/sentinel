import { useEffect, useRef } from "react";
import { Button } from "./button";
import { placesFor } from "./nav";

export default function ShortcutsHelp({
  keys,
  admin,
  on,
  onChange,
  onClose,
}: {
  /** The keys of the page underneath, with what they do. */
  keys: [string, string][];
  admin: boolean;
  on: boolean;
  onChange: (on: boolean) => void;
  onClose: () => void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  useEffect(() => dialog.current?.showModal(), []);
  const all = [...placesFor(admin).map(({ key, label }) => [`g ${key}`, `Go to ${label.toLowerCase()}`]), ...keys, ["?", "Show this list"]] as [string, string][];
  return (
    <dialog
      ref={dialog}
      onClose={onClose}
      aria-labelledby="shortcuts-title"
      className="m-auto w-[min(26rem,calc(100%-2rem))] rounded-panel border border-edge bg-ground p-5 text-ink"
    >
      <h2 id="shortcuts-title" className="text-lead">
        Keyboard shortcuts
      </h2>
      <dl className="mt-3 grid grid-cols-[auto_1fr] gap-x-4 gap-y-2">
        {all.map(([key, label]) => (
          <div key={key} className="contents">
            <dt>
              {key.split(" ").map((part) => (
                <kbd key={part} className="mr-1 inline-block min-w-6 rounded-control border border-edge px-1.5 text-center font-mono text-small">
                  {part}
                </kbd>
              ))}
            </dt>
            <dd>{label}</dd>
          </div>
        ))}
      </dl>
      <label className="mt-4 flex min-h-8 items-center gap-2">
        <input type="checkbox" className="size-4 accent-ink" checked={on} onChange={(event) => onChange(event.target.checked)} />
        Use single-key shortcuts
      </label>
      <div className="mt-4 flex justify-end">
        <Button onClick={() => dialog.current?.close()}>Close</Button>
      </div>
    </dialog>
  );
}
