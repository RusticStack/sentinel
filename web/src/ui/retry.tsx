"use client";
import { useRouter } from "next/navigation";
import { useTransition } from "react";
import { Button } from "./button";

export function Retry({ onRetry }: { onRetry?: () => void }) {
  const router = useRouter();
  const [busy, start] = useTransition();
  return (
    <Button busy={busy} onClick={() => (onRetry ? onRetry() : start(() => router.refresh()))}>
      {busy ? "Trying…" : "Try again"}
    </Button>
  );
}
