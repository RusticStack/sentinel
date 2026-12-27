"use client";
import { useRouter } from "next/navigation";
import { useEffect } from "react";
import { BusyButton } from "@/components/form/busy-button";
import { useChange } from "@/components/form/use-change";

const EVERY_MS = 3000;

export function BackUpNow({ running }: { running: boolean }) {
  const router = useRouter();
  const { busy, press } = useChange();
  useEffect(() => {
    if (!running) return;
    const timer = setInterval(() => document.hidden || router.refresh(), EVERY_MS);
    return () => clearInterval(timer);
  }, [running, router]);
  return (
    <BusyButton size="sm" busy={running || busy !== null} onClick={() => press("backup", "/api/v1/admin/backups", { body: {} }, "The backup has started.", "No backup was started.")}>
      {running ? "Backing up…" : "Back up now"}
    </BusyButton>
  );
}
