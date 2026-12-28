"use client";
import { useRouter } from "next/navigation";
import { type RefObject, useEffect, useState } from "react";
import { going } from "@/components/shell/going";
import { StateGlyph } from "@/components/state";
import { Command, CommandEmpty, CommandInput, CommandItem, CommandList } from "@/components/ui/command";
import { CheckIcon } from "@/components/ui/icons";
import { Popover, PopoverContent } from "@/components/ui/popover";
import { type RunsFilter, runsHref } from "@/lib/routes";
import { type Known, knownRepositories } from "./repositories";

const ALL = "*";

export default function RepositoryList({ open, onClose, button, filter }: { open: boolean; onClose: () => void; button: RefObject<HTMLButtonElement | null>; filter: RunsFilter }) {
  const router = useRouter();
  const [known, setKnown] = useState<Known[] | null>(null);
  useEffect(() => {
    if (open) void knownRepositories().then(setKnown);
  }, [open]);
  const choose = (name: string) => {
    onClose();
    going();
    router.replace(runsHref({ ...filter, repository: name === ALL ? undefined : name }), { scroll: false });
  };
  const chosen = filter.repository ?? ALL;
  return (
    <Popover open={open} onOpenChange={(next) => next || onClose()}>
      <PopoverContent anchor={button.current} finalFocus={() => button.current} aria-label="Choose a repository" className="w-80! p-0!">
        <Command onAction={(value) => choose(value as string)}>
          <CommandInput aria-label="Find a repository" placeholder="Find a repository" className="text-sm!" />
          <CommandEmpty className="data-empty:px-4!">No repository has this name.</CommandEmpty>
          <CommandList className="max-h-80!">
            <CommandItem value={ALL} label="All repositories">
              <span className="w-3.5" />
              <span className="flex-1">All repositories</span>
              {chosen === ALL ? <CheckIcon className="size-4 text-muted-foreground" /> : null}
            </CommandItem>
            {known?.map(({ name, state }) => (
              <CommandItem key={name} value={name} label={name}>
                {state ? <StateGlyph state={state} /> : <span className="w-3.5" />}
                <span className="min-w-0 flex-1 truncate" title={name}>
                  {name}
                </span>
                {chosen === name ? <CheckIcon className="size-4 text-muted-foreground" /> : null}
              </CommandItem>
            ))}
          </CommandList>
        </Command>
      </PopoverContent>
    </Popover>
  );
}
