"use client";
import { useRouter } from "next/navigation";
import { useTransition } from "react";
import { BusyButton } from "@/components/form/busy-button";

export function Retry({ onRetry }: { onRetry?: () => void }) {
  const router = useRouter();
  const [busy, start] = useTransition();
  return (
    <BusyButton size="sm" busy={busy} onClick={() => (onRetry ? onRetry() : start(() => router.refresh()))}>
      {busy ? "Trying…" : "Try again"}
    </BusyButton>
  );
}
