import type { Delivery } from "@/api/types";
import { Link } from "@/components/ui/link";

/** Reads the same whether or not the address already has an account, which nobody may learn here. */
export function CheckEmail({ email, by, joining = false }: { email?: string; by: Delivery; joining?: boolean }) {
  const address = email ? <strong className="font-medium wrap-anywhere">{email}</strong> : "that address";
  return (
    <div className="flex flex-col gap-3">
      {by === "email" ? (
        <p>
          If {address} can be used here, a message with a link is on its way to it. Open the link within 24 hours{joining ? " to confirm the address and join the organization" : ""}. It works once.
        </p>
      ) : (
        <p>
          This deployment sends no email. If {address} can be used here, an administrator makes the link on the controller's machine with{" "}
          <code className="font-mono text-xs">sentinel admin account email-link</code> and hands it to you{joining ? ". Opening it also lets you into the organization" : ""}.
        </p>
      )}
      <p className="text-muted-foreground">Where new accounts are reviewed, an administrator approves yours before you can sign in.</p>
      {by === "email" ? (
        <p className="text-muted-foreground">
          Nothing after a few minutes? Look in the spam folder, then{" "}
          <Link href="/verify-email" className="text-foreground underline decoration-line-strong hover:decoration-current">
            ask for a new link
          </Link>
          .
        </p>
      ) : null}
    </div>
  );
}
