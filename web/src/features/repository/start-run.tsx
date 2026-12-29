"use client";
import { useState } from "react";
import { useShortcut } from "@/components/shell/keys";
import { Button } from "@/components/ui/button";
import { later } from "@/lib/later";

const load = () => import("./start-run-dialog");
const StartRunDialog = later(load);

export function StartRun({ slug, name }: { slug: string; name: string }) {
  const [open, setOpen] = useState(false);
  useShortcut("s", "Start a run", () => setOpen(true));
  return (
    <>
      <Button aria-haspopup="dialog" aria-keyshortcuts="s" onPointerEnter={() => void load()} onFocus={() => void load()} onClick={() => setOpen(true)}>
        Start a run
      </Button>
      {open ? <StartRunDialog slug={slug} name={name} onClose={() => setOpen(false)} /> : null}
    </>
  );
}
