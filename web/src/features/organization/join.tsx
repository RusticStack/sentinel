"use client";
import { useEffect, useState } from "react";
import { Button } from "@/components/ui/button";
import { later } from "@/lib/later";

const load = () => import("./join-dialog");
const JoinDialog = later(load);

/** For a platform administrator who is no member. An address with `?join` asks at once: an invitation leads there. */
export function Join({ slug, me }: { slug: string; me: string }) {
  const [open, setOpen] = useState(false);
  useEffect(() => {
    if (new URLSearchParams(location.search).has("join")) setOpen(true);
  }, []);
  return (
    <>
      <Button size="sm" className="max-w-48 max-sm:max-w-28" aria-haspopup="dialog" onPointerEnter={load} onFocus={load} onClick={() => setOpen(true)}>
        <span className="truncate">Join {slug}</span>
      </Button>
      {open ? <JoinDialog slug={slug} me={me} onClose={() => setOpen(false)} /> : null}
    </>
  );
}
