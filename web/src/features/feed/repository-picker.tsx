"use client";
import { lazy, Suspense, useRef, useState } from "react";
import { buttonVariants } from "@/components/ui/button";
import { ChevronDownIcon } from "@/components/ui/icons";
import type { RunsFilter } from "@/lib/routes";

const load = () => import("./repository-list");
const RepositoryList = lazy(load);

/** A native select stops being one with a hundred entries, so this one has a field to type in. */
export function RepositoryPicker({ filter }: { filter: RunsFilter }) {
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
        className={buttonVariants({ className: "min-w-0 max-w-52 shrink! pr-2!" })}
      >
        <span className="truncate" title={filter.repository}>
          {filter.repository ?? "All repositories"}
        </span>
        <ChevronDownIcon className="size-3.5 text-muted-foreground" />
      </button>
      {used ? (
        <Suspense fallback={null}>
          <RepositoryList open={open} onClose={() => setOpen(false)} button={button} filter={filter} />
        </Suspense>
      ) : null}
    </>
  );
}
