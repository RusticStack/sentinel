import { Button, buttonVariants } from "@/components/ui/button";
import { DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";

/** In a dialog, for an account that has nothing yet to prove itself with. */
export const NeedsApp = ({ onClose }: { onClose: () => void }) => (
  <>
    <DialogHeader>
      <DialogTitle>Confirm that it is you</DialogTitle>
      <DialogDescription>
        This change needs an authenticator app. Your account signs in with GitHub and has no password to ask for instead. Set the app up on your account page,
        then do this again.
      </DialogDescription>
    </DialogHeader>
    <DialogFooter>
      <Button onClick={onClose}>Not now</Button>
      <a href="/account#second-factor" className={buttonVariants({ variant: "primary" })}>
        Set up the app
      </a>
    </DialogFooter>
  </>
);
