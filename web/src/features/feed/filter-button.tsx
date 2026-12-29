"use client";
import { type ComponentProps, lazy, Suspense, useRef, useState } from "react";
import { buttonVariants } from "@/components/ui/button";
import { ChevronDownIcon } from "@/components/ui/icons";
import { cn } from "@/lib/utils";

const load = () => import("./filter-list");
const FilterList = lazy(load);

/** A native select stops being one with a hundred entries, so this one has a field to type in. */
export function FilterButton({ name, shown, ...list }: { /** "Branch". */ name: string; /** What is chosen, in words. */ shown?: string } & Omit<ComponentProps<typeof FilterList>, "open" | "onClose" | "button" | "what">) {
  const button = useRef<HTMLButtonElement>(null);
  const [open, setOpen] = useState(false);
  const [used, setUsed] = useState(false);
  return (
    <>
      <button
        ref={button}
        type="button"
        aria-haspopup="dialog"
        aria-expanded={open}
        onPointerEnter={() => void load()}
        onFocus={() => void load()}
        onClick={() => {
          setUsed(true);
          setOpen(true);
        }}
        className={buttonVariants({ className: cn("max-w-56 shrink-0 pr-2! font-normal!", shown ? "border-line-strong! bg-secondary!" : "text-muted-foreground!") })}
      >
        <span className={shown ? "text-muted-foreground" : ""}>{name}</span>
        {shown ? (
          <span className="truncate font-medium" title={shown}>
            {shown}
          </span>
        ) : null}
        <ChevronDownIcon className="size-3.5 shrink-0 text-muted-foreground" />
      </button>
      {used ? (
        <Suspense fallback={null}>
          <FilterList open={open} onClose={() => setOpen(false)} button={button} what={name.toLowerCase()} {...list} />
        </Suspense>
      ) : null}
    </>
  );
}
