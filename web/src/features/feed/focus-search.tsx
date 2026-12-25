"use client";
import { useShortcut } from "@/ui/shortcuts";

export function FocusSearch() {
  useShortcut("/", "Search runs", () => document.querySelector<HTMLInputElement>('input[name="q"]')?.focus());
  return null;
}
