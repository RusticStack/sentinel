"use client";
import { type ReactNode, type SubmitEvent, useEffect, useRef, useState } from "react";

/** What is wrong with a form, by the name of its control; `form` is for what no single control can put right. */
export type Problems = Record<string, ReactNode>;

/**
 * A form that keeps what was typed when it is refused and takes the person to the first control to change. `submit`
 * resolves to the problems it found, or to nothing when the work is done; it also gets the form, to empty it or to read a
 * control with several values.
 */
export function useForm(submit: (values: Record<string, string>, form: HTMLFormElement) => Promise<Problems | void> | Problems | void) {
  const element = useRef<HTMLFormElement>(null);
  const working = useRef(false);
  const [busy, setBusy] = useState(false);
  const [problems, setProblems] = useState<Problems>({});

  // After the render that shows the problem, so that focus arrives at a control whose description is already there.
  useEffect(() => {
    for (const control of element.current?.elements ?? []) {
      if (control instanceof HTMLElement && problems[(control as HTMLInputElement).name]) return control.focus();
    }
  }, [problems]);

  return {
    busy,
    problems,
    setProblems,
    form: {
      ref: element,
      noValidate: true,
      // A browser that sends it without the page's script puts nothing of it into the address.
      method: "post" as const,
      async onSubmit(event: SubmitEvent<HTMLFormElement>) {
        event.preventDefault();
        if (working.current) return;
        working.current = true;
        setBusy(true);
        const target = event.currentTarget;
        const found = await submit(Object.fromEntries(new FormData(target)) as Record<string, string>, target);
        working.current = false;
        setBusy(false);
        setProblems(found ?? {});
      },
    },
  };
}
