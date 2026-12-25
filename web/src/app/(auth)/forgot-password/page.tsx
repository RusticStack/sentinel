import type { Metadata } from "next";
import { AuthPage } from "@/ui/auth-page";
import { Link } from "@/ui/link";

export const metadata: Metadata = { title: "Forgot your password?" };

const FIND = "sqlite3 DIR/metadata.sqlite \"SELECT username FROM local_credentials JOIN users ON users.id = user_id WHERE email = 'ADDRESS'\"";
const RESET = "sentinel admin recover --data-dir DIR --username NAME";

export default function ForgotPasswordPage() {
  return (
    <AuthPage>
      <h1 className="mt-6 text-title">Forgot your password?</h1>
      <div className="mt-3 space-y-3">
        <p>
          Sentinel does not reset passwords by email, because then anyone who can read your mail could sign in as you. Ask an administrator of this
          deployment to set a new password for you, then change it on your account page.
        </p>
        <p>If your account is linked to GitHub, you can still sign in that way.</p>
        <details className="rounded-panel border border-edge px-4 py-3">
          <summary className="font-semibold">For the administrator</summary>
          <div className="mt-3 space-y-3 text-small">
            <p>
              Stop the controller, because the command needs its database. Run it on the controller's host, as the account that runs the controller, with{" "}
              <code className="font-mono">DIR</code> its data directory. It reads the new password from standard input, signs the account out everywhere and
              lifts its lock after wrong passwords.
            </p>
            <Command>{RESET}</Command>
            <p>Somebody who registered with an email address has a generated user name. This finds it; write the address in lower case.</p>
            <Command>{FIND}</Command>
          </div>
        </details>
      </div>
      <p className="mt-6 text-small">
        <Link href="/login" className="underline">
          Back to sign-in
        </Link>
      </p>
    </AuthPage>
  );
}

const Command = ({ children }: { children: string }) => (
  <pre className="rounded-control bg-surface p-3 font-mono break-words whitespace-pre-wrap">{children}</pre>
);
