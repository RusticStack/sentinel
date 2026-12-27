"use client";
import { Switch } from "@/components/ui/checkbox";
import { Dialog, DialogContent, DialogTitle } from "@/components/ui/dialog";
import { Kbd } from "@/components/ui/kbd";
import type { Place } from "@/lib/nav";
import { pageKeys, setSingleKeys, useSingleKeys } from "./keys";

/** Every key that does something now. */
export default function Help({ open, onClose, places, mac }: { open: boolean; onClose: () => void; places: Place[]; mac: boolean }) {
  const on = useSingleKeys();
  const page = [...pageKeys].filter(([, { label }]) => label).map(([key, { label }]): [string[], string] => [[key.length === 1 ? key.toUpperCase() : key], label]);
  return (
    <Dialog open={open} onOpenChange={(next) => next || onClose()}>
      <DialogContent initialFocus="content" className="max-w-xl!">
        <DialogTitle>Keyboard shortcuts</DialogTitle>
        <div className="grid gap-x-10 gap-y-5 sm:grid-cols-2">
          <div className="flex flex-col gap-5">
            {page.length ? <Keys title="This page" keys={page} /> : null}
            <Keys title="Everywhere" keys={[[[mac ? "⌘" : "Ctrl", "K"], "Jump to"], [["["], "Fold the sidebar"], [["?"], "This list"], [["Esc"], "Close, or leave a field"]]} />
          </div>
          <Keys title="Go to" keys={places.map(({ key, label }) => [["G", key.toUpperCase()], label])} />
        </div>
        <label className="-mx-5 -mb-5 flex items-center justify-between gap-4 border-t bg-well px-5 py-3">
          <span>
            Single keys
            <span className="block text-xs text-muted-foreground">Turn them off if software types keys for you. {mac ? "⌘" : "Ctrl"} K stays.</span>
          </span>
          <Switch aria-label="Use single-key shortcuts" checked={on} onChange={(event) => setSingleKeys(event.target.checked)} />
        </label>
      </DialogContent>
    </Dialog>
  );
}

const Keys = ({ title, keys }: { title: string; keys: [string[], string][] }) => (
  <section>
    <h3 className="pb-1 text-xs text-faint">{title}</h3>
    <dl className="flex flex-col">
      {keys.map(([each, label]) => (
        <div key={label} className="flex h-7.5 items-center justify-between gap-4">
          <dd className="order-first">{label}</dd>
          <dt className="flex gap-1">
            {each.map((key) => (
              <Kbd key={key} className="pointer-coarse:inline-flex">
                {key}
              </Kbd>
            ))}
          </dt>
        </div>
      ))}
    </dl>
  </section>
);
