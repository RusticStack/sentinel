import type { Metadata } from "next";
import { Command, Disclosure } from "@/components/page/disclosure";
import { HelpLink } from "@/components/page/help-link";
import { SignedOut } from "@/components/page/signed-out";

export const metadata: Metadata = { title: "Forgot your password?" };

const RESET = "sudo sentinel admin recover --username NAME < new-password";

export default function ForgotPasswordPage() {
  return (
    <SignedOut title="Forgot your password?" help={<HelpLink href="/login">Back to sign-in</HelpLink>}>
      <div className="mb-5 flex flex-col gap-3">
        <p>Ask an administrator of this deployment to set a new one, then change it on your account page.</p>
        <p className="text-muted-foreground">Sentinel sends no reset links: whoever can read your mail could sign in as you. If your account is linked to GitHub, you can still sign in that way.</p>
      </div>
      <Disclosure title="For the administrator">
          <p>Put the new password into a file that only you can read, then run this on the controller's machine:</p>
          <Command>{RESET}</Command>
          <p>
            <code className="font-mono text-foreground">NAME</code> is the user name, which the members page of the person's organization shows. The command signs the account out everywhere and lifts its lock after wrong passwords.
          </p>
        </Disclosure>
    </SignedOut>
  );
}
