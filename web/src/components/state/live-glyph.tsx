"use client";
import type { ComponentProps } from "react";
import { useOverTime } from "@/lib/clock";
import { StateGlyph } from "./state-glyph";

/** The mark of something that runs since `since`: its dial turns, in 24 steps over the usual time. */
export function LiveGlyph({ since, usual, ...rest }: Omit<ComponentProps<typeof StateGlyph>, "progress"> & { since: number | null; usual: number | null }) {
  const known = since !== null && usual !== null && usual > 0;
  const share = useOverTime((now) => (known ? Math.min(24, Math.floor((24 * (now - since)) / usual)) / 24 : 1), known);
  return <StateGlyph {...rest} progress={share} />;
}
