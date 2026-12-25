"use client";
import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";

const EVERY_MS = 20_000;

export function KeepCurrent({ label }: { label: string }) {
  const router = useRouter();
  const [on, setOn] = useState(true);
  useEffect(() => {
    if (!on) return;
    const timer = setInterval(() => {
      if (document.visibilityState === "visible") router.refresh();
    }, EVERY_MS);
    return () => clearInterval(timer);
  }, [on, router]);
  return (
    <label className="flex min-h-6 items-center gap-2">
      <input type="checkbox" className="size-4 accent-ink" checked={on} onChange={(event) => setOn(event.target.checked)} />
      {label}
    </label>
  );
}
