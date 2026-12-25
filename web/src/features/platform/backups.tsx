"use client";
import { useRouter } from "next/navigation";
import { useEffect } from "react";
import { Button } from "@/ui/button";
import { useChange } from "@/ui/use-change";

const EVERY_MS = 3000;

export function BackUpNow({ running }: { running: boolean }) {
  const router = useRouter();
  const { busy, press } = useChange();
  useEffect(() => {
    if (!running) return;
    const timer = setInterval(() => router.refresh(), EVERY_MS);
    return () => clearInterval(timer);
  }, [running, router]);
  return (
    <Button busy={running || busy !== null} onClick={() => press("backup", "/api/v1/admin/backups", { body: {} }, "The backup has started.", "No backup was started.")}>
      {running ? "Backing up…" : "Back up now"}
    </Button>
  );
}
