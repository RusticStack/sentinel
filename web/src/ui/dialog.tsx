"use client";
import { type ReactNode, useEffect, useRef } from "react";

/** The browser's own modal: it keeps focus inside and gives it back. It is open for as long as it is rendered. */
export function Dialog({
  title,
  onClose,
  stay = false,
  children,
}: {
  title: string;
  /** Called when the person dismisses it. */
  onClose?: () => void;
  /** Cannot be dismissed: what it shows would be lost. */
  stay?: boolean;
  children: ReactNode;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const opener = document.activeElement;
    dialog.current?.showModal();
    // Taking an open dialog out of the page does not give focus back; closing it does.
    return () => {
      if (opener instanceof HTMLElement && opener.isConnected) opener.focus();
    };
  }, []);
  return (
    <dialog
      ref={dialog}
      onCancel={(event) => stay && event.preventDefault()}
      // A second Escape closes the dialog whatever `cancel` says.
      onClose={() => (stay ? dialog.current?.showModal() : onClose?.())}
      aria-labelledby="dialog-title"
      className="m-auto w-[min(30rem,calc(100%-2rem))] rounded-panel border border-edge bg-ground p-5 text-ink"
    >
      <h2 id="dialog-title" className="text-lead">
        {title}
      </h2>
      {children}
    </dialog>
  );
}
