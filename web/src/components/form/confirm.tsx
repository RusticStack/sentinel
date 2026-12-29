"use client";
import { type ReactNode, useEffect, useRef, useState } from "react";
import { AlertDialog, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogTitle } from "@/components/ui/alert-dialog";
import { DialogFooter } from "@/components/ui/dialog";
import { BusyButton } from "./busy-button";
import { FormProblem } from "./form-problem";

interface ConfirmProps {
  title: string;
  /** The verb on the button that does it, the same as in the title. */
  action: string;
  /** The words on the button that does not. */
  keep?: string;
  /** Resolves to null once it is done, or to why it was not. */
  onConfirm: () => Promise<string | null>;
  onClose: () => void;
  /** The change takes away what opened the question: the focus goes to the page's heading instead. */
  leaves?: boolean;
  /** A field the change needs, such as a reason. */
  question?: ReactNode;
  /** Says what is lost and what stays. */
  children: ReactNode;
}

/** Asks before something that cannot be undone. Load it with `later`: most readers of a page never see it. */
export default function Confirm({ title, action, keep = "Keep it", onConfirm, onClose, leaves, question, children }: ConfirmProps) {
  const [busy, setBusy] = useState(false);
  const done = useRef(false);
  useEffect(
    () => () => {
      if (done.current) requestAnimationFrame(() => document.querySelector("h1")?.focus());
    },
    [],
  );
  const [error, setError] = useState<string | null>(null);
  return (
    <AlertDialog open onOpenChange={(open) => open || onClose()}>
      <AlertDialogContent>
        <div className="flex flex-col gap-1.5">
          <AlertDialogTitle>{title}</AlertDialogTitle>
          <AlertDialogDescription render={<div className="flex flex-col gap-2" />}>{children}</AlertDialogDescription>
        </div>
        {question}
        <FormProblem>{error}</FormProblem>
        <DialogFooter>
          <AlertDialogCancel>{keep}</AlertDialogCancel>
          <BusyButton
            variant="danger"
            busy={busy}
            onClick={async () => {
              setBusy(true);
              const refusal = await onConfirm();
              if (refusal === null) {
                done.current = leaves === true;
                return onClose();
              }
              setBusy(false);
              setError(refusal);
            }}
          >
            {action}
          </BusyButton>
        </DialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}
