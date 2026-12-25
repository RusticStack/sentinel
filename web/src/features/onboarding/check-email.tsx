import type { Delivery } from "@/api/types";
import { Link } from "@/ui/link";

/** Reads the same whether or not the address already has an account, which nobody may learn here. */
export function CheckEmail({ email, by, joining = false }: { email?: string; by: Delivery; joining?: boolean }) {
  const address = email ? <strong className="break-words">{email}</strong> : "that address";
  return (
    <div className="mt-3 space-y-3">
      {by === "email" ? (
        <>
          <p>
            If {address} can be used here, a message with a link is on its way to it. Open the link within 24 hours
            {joining ? " to confirm the address and join the organization" : ""}. It works once.
          </p>
          <p className="text-quiet">
            Nothing after a few minutes? Look in the spam folder, then{" "}
            <Link href="/verify-email" className="underline">
              ask for a new link
            </Link>
            .
          </p>
        </>
      ) : (
        <p>
          This deployment sends no email. If {address} can be used here, an administrator makes the link on the controller's host with{" "}
          <code className="font-mono text-small">sentinel admin account email-link</code> and hands it to you
          {joining ? ". Opening it also lets you into the organization" : ""}.
        </p>
      )}
      <p className="text-quiet">Where new accounts are reviewed, an administrator approves yours before you can sign in.</p>
    </div>
  );
}
