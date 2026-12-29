import type { KeyboardEvent, ReactNode } from "react";
import { useRef } from "react";
import { Button, buttonVariants } from "@/components/ui/button";
import { ChevronDownIcon, ChevronUpIcon, ClockIcon, DownloadIcon, EllipsisIcon, FileTextIcon, MaximizeIcon, MinimizeIcon, SearchIcon, WrapTextIcon, XIcon } from "@/components/ui/icons";
import { InputGroup, InputGroupInput } from "@/components/ui/input-group";
import { MenuButton, type MenuEntry } from "@/components/ui/menu-button";
import { StateGlyph } from "@/components/state";
import { summary, type useSearch } from "@/features/logs/use-search";
import type { LogTimes } from "@/components/shell/cookies";
import { useShortcut } from "@/components/shell/keys";
import { cn } from "@/lib/utils";

export interface LogToolbarProps {
  search: ReturnType<typeof useSearch>;
  wrap: boolean;
  onWrap: (on: boolean) => void;
  times: LogTimes;
  onTimes: (on: LogTimes) => void;
  /** Over the whole window. */
  full: boolean;
  onFull: (on: boolean) => void;
  /** Null: nothing is written any more. */
  following: boolean | null;
  onFollow: (on: boolean) => void;
  /** Null: there is no error to go to. */
  onError: (() => void) | null;
  /** The whole log, as a file and to read. */
  text: { file: string; raw: string } | null;
  /** Places in the log to go to. */
  menus: { label: string; items: MenuEntry[] }[];
  /** Goes back to the lines. */
  onLeave: () => void;
}

const NEXT: Record<"none" | "since" | "clock", { label: string; times: LogTimes }> = {
  none: { label: "Show times", times: "since" },
  since: { label: "Show the time of day", times: "clock" },
  clock: { label: "Hide times", times: null },
};
const TOGGLE = "aria-pressed:bg-accent aria-pressed:text-foreground";

export function LogToolbar({ search, wrap, onWrap, times, onTimes, full, onFull, following, onFollow, onError, text, menus, onLeave }: LogToolbarProps) {
  const input = useRef<HTMLInputElement>(null);
  useShortcut("/", "Search this log", () => {
    input.current?.focus();
    input.current?.select();
  }, { action: false });
  useShortcut("n", "Next match", () => search.next(1), { action: false });
  useShortcut("N", "Previous match", () => search.next(-1), { action: false });
  useShortcut("w", "Wrap long lines", () => onWrap(!wrap));
  const next = NEXT[times ?? "none"];
  useShortcut("t", next.label, () => onTimes(next.times));
  useShortcut("z", full ? "Leave full screen" : "Full screen", () => onFull(!full));
  useShortcut("f", "Follow the newest line", () => onFollow(!following), { on: following !== null });
  useShortcut("e", "Jump to the error", () => onError?.(), { on: onError !== null });

  function key(event: KeyboardEvent) {
    if (event.key === "Enter") search.next(event.shiftKey ? -1 : 1);
    else if (event.key === "Escape") {
      if (search.text) search.setText("");
      else onLeave();
    } else return;
    event.preventDefault();
  }
  const { found } = search;
  // On a phone all of it is in one row, and what has no room there is in this menu.
  const more: MenuEntry[] = [
    ...(onError ? [{ label: "Jump to the error", icon: <StateGlyph state="failed" />, onSelect: onError }] : []),
    { label: wrap ? "Do not wrap lines" : "Wrap long lines", icon: <WrapTextIcon />, onSelect: () => onWrap(!wrap) },
    { label: next.label, icon: <ClockIcon />, onSelect: () => onTimes(next.times) },
    { label: full ? "Leave full screen" : "Full screen", icon: full ? <MinimizeIcon /> : <MaximizeIcon />, onSelect: () => onFull(!full) },
    ...(text
      ? [
          { label: "Download the log", icon: <DownloadIcon />, onSelect: () => location.assign(text.file) },
          { label: "Open as plain text", icon: <FileTextIcon />, onSelect: () => void open(text.raw, "_blank", "noopener") },
        ]
      : []),
    ...menus.flatMap(({ label, items }) => ["separator" as const, { heading: label }, ...items]),
  ];
  return (
    <div role="toolbar" aria-label="Log" className="flex shrink-0 flex-wrap items-center gap-2 border-b px-(--gutter) py-2">
      <div role="search" className="flex min-w-0 flex-1 basis-60 items-center gap-1 max-md:basis-0 md:max-w-md">
        <InputGroup className="h-7! flex-1 pointer-coarse:h-10!">
          <SearchIcon className="size-3.5 shrink-0" />
          <InputGroupInput ref={input} type="search" aria-label="Find in this log" placeholder="Find in this log" value={search.text} onChange={(event) => search.setText(event.target.value)} onKeyDown={key} maxLength={256} autoComplete="off" autoCapitalize="none" spellCheck={false} />
          <span role="status" className={cn("max-w-48 shrink-0 truncate text-xs", found?.error ? "text-warn" : "")} title={found?.error ?? undefined}>
            {found ? summary(found, search.at) : ""}
          </span>
          {search.text ? (
            <button type="button" aria-label="Clear the search" onClick={() => search.setText("")} className="-mr-1 flex size-5 shrink-0 items-center justify-center rounded-sm transition-colors hover:text-foreground pointer-coarse:size-8">
              <XIcon className="size-3.5" />
            </button>
          ) : null}
        </InputGroup>
        <Button variant="ghost" size="icon-sm" aria-label="Previous match" className={found ? undefined : "max-md:hidden"} disabled={!found?.matches.length} onClick={() => search.next(-1)}>
          <ChevronUpIcon className="size-4" />
        </Button>
        <Button variant="ghost" size="icon-sm" aria-label="Next match" className={found ? undefined : "max-md:hidden"} disabled={!found?.matches.length} onClick={() => search.next(1)}>
          <ChevronDownIcon className="size-4" />
        </Button>
      </div>
      {found?.more && !found.busy ? (
        <Button variant="ghost" size="sm" onClick={search.more}>
          Search further
        </Button>
      ) : null}
      <div className="ml-auto flex items-center gap-1">
        {menus.map(({ label, items }) => (
          <MenuButton key={label} items={items} align="start" menuLabel={label} menuClassName="max-w-80" className={cn(buttonVariants({ variant: "ghost", size: "sm" }), "max-md:hidden")}>
            {label}
            <ChevronDownIcon className="size-3.5 text-faint" />
          </MenuButton>
        ))}
        <Toggle on={wrap} label="Wrap long lines" keyName="W" onChange={onWrap}>
          <WrapTextIcon className="size-4" />
        </Toggle>
        {/* Three states, so its name says what a press does. */}
        <Button variant="ghost" size="icon-sm" aria-label={next.label} title={`${next.label} (T)`} className={cn("max-md:hidden", times ? "bg-accent text-foreground" : "")} onClick={() => onTimes(next.times)}>
          <ClockIcon className="size-4" />
        </Button>
        <Button variant="ghost" size="icon-sm" aria-label={full ? "Leave full screen" : "Full screen"} title={full ? "Leave full screen (Escape)" : "Full screen (Z)"} className="max-md:hidden" onClick={() => onFull(!full)}>
          {full ? <MinimizeIcon className="size-4" /> : <MaximizeIcon className="size-4" />}
        </Button>
        {text ? (
          <>
            <a href={text.file} download aria-label="Download the log" title="Download the log" className={cn(buttonVariants({ variant: "ghost", size: "icon-sm" }), "max-md:hidden")}>
              <DownloadIcon className="size-4" />
            </a>
            <a href={text.raw} target="_blank" rel="noopener" aria-label="Open as plain text" title="Open as plain text" className={cn(buttonVariants({ variant: "ghost", size: "icon-sm" }), "max-md:hidden")}>
              <FileTextIcon className="size-4" />
            </a>
          </>
        ) : null}
        {following === null ? null : (
          <Button variant="ghost" size="sm" aria-pressed={following} title="F" className={TOGGLE} onClick={() => onFollow(!following)}>
            <span className={cn("size-1.5 rounded-full", following ? "bg-live" : "bg-trace")} />
            {following ? "Following" : "Follow"}
          </Button>
        )}
        {onError ? (
          <Button size="sm" title="E" onClick={onError} className={cn("ml-1", search.text ? "max-md:hidden" : "")}>
            Jump to the error
          </Button>
        ) : null}
      </div>
      <MenuButton items={more} aria-label="More" className={cn(buttonVariants({ variant: "ghost", size: "icon-sm" }), "md:hidden")}>
        <EllipsisIcon className="size-4" />
      </MenuButton>
    </div>
  );
}

function Toggle({ on, label, keyName, onChange, children }: { on: boolean; label: string; keyName: string; onChange: (on: boolean) => void; children: ReactNode }) {
  return (
    <Button variant="ghost" size="icon-sm" aria-pressed={on} aria-label={label} title={`${label} (${keyName})`} className={cn(TOGGLE, "max-md:hidden")} onClick={() => onChange(!on)}>
      {children}
    </Button>
  );
}
