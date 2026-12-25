"use client";
import { type ReactNode, useEffect, useRef, useState } from "react";
import { Button } from "./button";

/** Asks before something that cannot be undone. The browser's own modal keeps focus inside and gives it back. */
export default function Confirm({
  title,
  action,
  keep = "Keep it",
  onConfirm,
  onClose,
  children,
}: {
  title: string;
  /** The verb on the button that does it. */
  action: string;
  /** The words on the button that does not. */
  keep?: string;
  /** Resolves to null once it is done, or to why it was not. */
  onConfirm: () => Promise<string | null>;
  onClose: () => void;
  children: ReactNode;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => dialog.current?.showModal(), []);
  return (
    <dialog
      ref={dialog}
      onClose={onClose}
      aria-labelledby="confirm-title"
      className="m-auto w-[min(28rem,calc(100%-2rem))] rounded-panel border border-edge bg-ground p-5 text-ink"
    >
      <h2 id="confirm-title" className="text-lead">
        {title}
      </h2>
      <div className="mt-2 text-quiet">{children}</div>
      <p role="alert" className="mt-3 text-fail empty:hidden">
        {error}
      </p>
      <div className="mt-5 flex flex-wrap justify-end gap-3">
        <Button onClick={() => dialog.current?.close()}>{keep}</Button>
        <Button
          look="danger"
          busy={busy}
          onClick={async () => {
            setBusy(true);
            const refusal = await onConfirm();
            if (refusal === null) return dialog.current?.close();
            setBusy(false);
            setError(refusal);
          }}
        >
          {action}
        </Button>
      </div>
    </dialog>
  );
}
