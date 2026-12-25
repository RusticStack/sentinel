"use client";
import { useCallback, useRef, useState } from "react";

type Problems<Name extends string> = Partial<Record<Name | "form", string>>;

/**
 * What is wrong with a form, by the `name` of its controls; "form" is for what no single control can answer for.
 * `show` puts focus on the first control in trouble and says whether there was none. The controls keep their own
 * values, so nothing typed is lost when a change is refused.
 */
export function useProblems<Name extends string>() {
  const form = useRef<HTMLFormElement>(null);
  const [problems, setProblems] = useState<Problems<Name>>({});
  const show = useCallback((next: Problems<Name>) => {
    setProblems(next);
    const names = Object.keys(next);
    const control = form.current?.elements.namedItem(names.find((name) => name !== "form") ?? "");
    const first = control instanceof RadioNodeList ? control[0] : control;
    if (first instanceof HTMLElement) first.focus();
    return !names.length;
  }, []);
  return { form, problems, show };
}
