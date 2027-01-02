"use client";
import { type ReactNode, useEffect, useRef, useState } from "react";
import type { Fault } from "@/api/loaded";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { LastStep, type Proof } from "./last-step";

interface FinalProps {
  /** A question. Both dialogs ask it. */
  title: string;
  /** The verb on the button that does it, the same as in the title. */
  action: string;
  /** What has to be typed in the second dialog. */
  name: string;
  /** Said once more beside that. */
  last: ReactNode;
  /** The words on the button that does not. */
  keep?: string;
  /** Resolves to null once it is done, or to why it was not. */
  onConfirm: (proof: Proof) => Promise<Fault | string | null>;
  onClose: () => void;
  /** The change takes away what opened the question: the focus goes to the page's heading instead. */
  leaves?: boolean;
  /** A field the change needs, such as a reason. */
  question?: ReactNode;
  /** What is lost is still being counted. */
  counting?: boolean;
  /** Says what is lost and what stays. */
  children: ReactNode;
}

/** Two dialogs before something that nobody can bring back, the second with the name and the proof. Load it with `later`. */
export default function Final({ title, action, name, last, keep = "Keep it", onConfirm, onClose, leaves, question, counting = false, children }: FinalProps) {
  const [step, setStep] = useState<"first" | "last">("first");
  const done = useRef(false);
  useEffect(
    () => () => {
      if (done.current) requestAnimationFrame(() => document.querySelector("h1")?.focus());
    },
    [],
  );
  return (
    <Dialog open onOpenChange={(open) => open || onClose()}>
      {/* A dialog of its own for the last question, so that it is read out and takes the focus. */}
      <DialogContent key={step}>
        {step === "last" ? (
          <LastStep
            title={title}
            name={name}
            action={action}
            onConfirm={async (proof) => {
              const refused = await onConfirm(proof);
              done.current = refused === null && leaves === true;
              return refused;
            }}
            onBack={() => setStep("first")}
            onClose={onClose}
          >
            {last}
          </LastStep>
        ) : (
          <form
            method="post"
            noValidate
            className="flex flex-col gap-4"
            onSubmit={(event) => {
              event.preventDefault();
              const reason = event.currentTarget.querySelector<HTMLInputElement>("[name=reason]");
              if (reason && !reason.value.trim()) return reason.focus();
              setStep("last");
            }}
          >
            <DialogHeader>
              <DialogTitle>{title}</DialogTitle>
              <DialogDescription render={<div className="flex flex-col gap-2" />}>{children}</DialogDescription>
            </DialogHeader>
            {question}
            <DialogFooter>
              <Button onClick={onClose}>{keep}</Button>
              <Button type="submit" variant="primary" disabled={counting}>
                Continue
              </Button>
            </DialogFooter>
          </form>
        )}
      </DialogContent>
    </Dialog>
  );
}
