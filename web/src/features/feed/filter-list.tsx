"use client";
import { type ReactNode, type RefObject, useEffect, useState } from "react";
import { Command, CommandEmpty, CommandInput, CommandItem, CommandList } from "@/components/ui/command";
import { CheckIcon } from "@/components/ui/icons";
import { Popover, PopoverContent } from "@/components/ui/popover";

export interface Choice {
  value: string;
  label: string;
  mark?: ReactNode;
}

const ANY = "\u0000any";
const TYPED = "\u0000typed";

interface FilterListProps {
  open: boolean;
  onClose: () => void;
  button: RefObject<HTMLButtonElement | null>;
  /** "branch". */
  what: string;
  /** The choice that is none: "Every branch". Without it one is always chosen. */
  any?: string;
  chosen: string | undefined;
  choices: readonly Choice[] | (() => Promise<Choice[]>);
  /** What is not in the list can be typed, because the list holds only what was seen of late. */
  free?: boolean;
  onChoose: (value: string | undefined) => void;
}

export default function FilterList({ open, onClose, button, what, any, chosen, choices, free, onChoose }: FilterListProps) {
  const [read, setRead] = useState<Choice[] | null>(null);
  const [typed, setTyped] = useState("");
  // A popover that is open when it mounts counts as part of the page and leaves the focus where it was.
  const [mounted, setMounted] = useState(false);
  useEffect(() => setMounted(true), []);
  useEffect(() => {
    // What was typed the last time is still there when it opens again while it fades.
    if (open) setTyped("");
    if (open && typeof choices === "function") void choices().then(setRead);
  }, [open]);
  const list = typeof choices === "function" ? read : choices;
  const known = chosen === undefined || list?.some(({ value }) => value === chosen);
  const text = typed.trim();
  const choose = (value: string) => {
    onClose();
    onChoose(value === ANY ? undefined : value === TYPED ? text : value);
  };
  const row = ({ value, label, mark }: Choice) => (
    <CommandItem key={value} value={value} label={label}>
      <span className="flex w-4 shrink-0 justify-center">{mark}</span>
      <span className="min-w-0 flex-1 truncate" title={label}>
        {label}
      </span>
      {(chosen ?? ANY) === value ? <CheckIcon className="size-4 text-muted-foreground" /> : null}
    </CommandItem>
  );
  return (
    <Popover open={open && mounted} onOpenChange={(next) => next || onClose()}>
      <PopoverContent anchor={button.current} finalFocus={() => button.current} aria-label={`Choose the ${what}`} className="w-72! p-0!">
        <Command query={typed} onAction={(value) => choose(value as string)} onQueryChange={setTyped}>
          <CommandInput aria-label={`Find the ${what}`} placeholder={free ? "Find, or type a name" : "Find"} className="text-sm!" />
          <CommandEmpty className="data-empty:px-4!">{typeof choices === "function" && !read ? "Reading…" : "Nothing has this name."}</CommandEmpty>
          <CommandList className="max-h-80!">
            {any === undefined ? null : row({ value: ANY, label: any })}
            {known ? null : row({ value: chosen, label: chosen })}
            {list?.map(row)}
            {free && text && !list?.some(({ value }) => value === text) ? row({ value: TYPED, label: any === undefined ? `“${text}”` : `Only “${text}”` }) : null}
          </CommandList>
        </Command>
      </PopoverContent>
    </Popover>
  );
}
