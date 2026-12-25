"use client";
import { useState } from "react";
import { Button } from "./button";

/** `what` names the copied thing to somebody who cannot see what the button stands beside. */
export function Copy({ text, what }: { text: string; what: string }) {
  const [said, setSaid] = useState("");
  return (
    <>
      <Button
        onClick={() =>
          navigator.clipboard.writeText(text).then(
            () => setSaid("Copied"),
            () => setSaid("Select it to copy"),
          )
        }
      >
        {said || "Copy"}
        <span className="sr-only"> {what}</span>
      </Button>
      <span role="status" className="sr-only">
        {said}
      </span>
    </>
  );
}
