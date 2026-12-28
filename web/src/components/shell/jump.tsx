"use client";
import { SearchIcon } from "@/components/ui/icons";
import { Kbd } from "@/components/ui/kbd";
import { show } from "./open";

/** Looks like a field and opens the palette, which has the real one. */
export const Jump = ({ keys }: { keys: string }) => (
  <button
    type="button"
    aria-haspopup="dialog"
    aria-keyshortcuts={keys.startsWith("C") ? "Control+K" : "Meta+K"}
    data-tip="Jump to"
    data-tip-key={keys}
    onClick={() => show("palette")}
    className="flex h-7.5 w-full items-center gap-2.5 rounded-md border bg-background pr-1 pl-[7px] text-left text-sm text-faint transition-colors hover:border-line-strong hover:text-muted-foreground focus-visible:outline-offset-[-2px] pointer-coarse:h-10 rail:w-8 rail:border-transparent rail:bg-transparent rail:hover:bg-accent"
  >
    <SearchIcon />
    <span className="flex-1 rail:sr-only">Jump to</span>
    <Kbd className="rail:hidden">{keys}</Kbd>
  </button>
);
