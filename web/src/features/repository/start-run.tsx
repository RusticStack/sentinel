"use client";
import { lazy, Suspense, useState } from "react";
import { useShortcut } from "@/components/shell/keys";
import { Button } from "@/components/ui/button";

const load = () => import("./start-run-dialog");
const StartRunDialog = lazy(load);

export function StartRun({ slug, name }: { slug: string; name: string }) {
  const [open, setOpen] = useState(false);
  useShortcut("s", "Start a run", () => setOpen(true));
  return (
    <>
      <Button aria-haspopup="dialog" aria-keyshortcuts="s" onPointerEnter={() => void load()} onFocus={() => void load()} onClick={() => setOpen(true)}>
        Start a run
      </Button>
      <Suspense fallback={null}>{open ? <StartRunDialog slug={slug} name={name} onClose={() => setOpen(false)} /> : null}</Suspense>
    </>
  );
}
