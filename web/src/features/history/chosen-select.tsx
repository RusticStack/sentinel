"use client";
import type { ComponentProps } from "react";
import { useRef } from "react";
import { NativeSelect } from "@/components/ui/native-select";

/**
 * A select that sends its form once a pointer has chosen. With the keyboard every arrow is a choice, and somebody on the
 * way to the fourth entry does not want the page of the second: there the form has a button.
 */
export function ChosenSelect(props: ComponentProps<typeof NativeSelect>) {
  const pointed = useRef(false);
  return (
    <NativeSelect
      {...props}
      onPointerDown={() => (pointed.current = true)}
      onKeyDown={() => (pointed.current = false)}
      onChange={(event) => {
        const { form } = event.currentTarget;
        // Without the text of a search there is nothing to send yet.
        if (pointed.current && form?.checkValidity()) form.requestSubmit();
      }}
    />
  );
}
