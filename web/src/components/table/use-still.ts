"use client";
import { type RefObject, useEffect, useRef, useState } from "react";

/** After its last move the pointer rests, and nobody is about to press. */
const REST_MS = 3_000;

/**
 * `value`, but the one there was for as long as a pointer moves over `area`: a row that is about to be pressed must not
 * become another one. It is let go of when the pointer leaves, rests for `rest`, or has pressed.
 */
export function useStill<T>(area: RefObject<HTMLElement | null>, value: T, rest = REST_MS): T {
  const [held, hold] = useState<{ value: T } | null>(null);
  const latest = useRef(value);
  latest.current = value;
  useEffect(() => {
    const element = area.current;
    if (!element) return;
    let until = 0;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const letGo = () => {
      clearTimeout(timer);
      timer = undefined;
      hold(null);
    };
    const look = () => {
      const left = until - performance.now();
      if (left <= 0) return letGo();
      timer = setTimeout(look, left);
    };
    const moved = () => {
      until = performance.now() + rest;
      if (timer !== undefined) return;
      timer = setTimeout(look, rest);
      hold({ value: latest.current });
    };
    const over = new AbortController();
    const options = { passive: true, signal: over.signal };
    element.addEventListener("pointermove", moved, options);
    element.addEventListener("pointerdown", moved, options);
    element.addEventListener("pointerleave", letGo, options);
    element.addEventListener("click", letGo, options);
    return () => {
      over.abort();
      clearTimeout(timer);
    };
  }, [area, rest]);
  return held ? held.value : value;
}
