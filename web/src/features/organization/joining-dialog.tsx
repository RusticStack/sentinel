"use client";
import { useState } from "react";
import type { Organization } from "@/api/administration";
import { BusyButton } from "@/components/form/busy-button";
import { Choices } from "@/components/form/choices";
import { FormProblem } from "@/components/form/form-problem";
import { why } from "@/components/form/use-change";
import { useForm } from "@/components/form/use-form";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Link } from "@/components/ui/link";
import { organizationHref, platformHref } from "@/lib/places";
import { ReasonQuestion, useAccessChange } from "./reason";

const SOURCES = [
  { value: "app", label: "Administrators decide here", hint: "They add people, give roles and take them away." },
  { value: "github", label: "GitHub decides", hint: "Owners there administer here, members become operators, and what each may do in a repository follows their permission there." },
];

export default function JoiningDialog({ slug, membership, connected, platform, onClose }: { slug: string; membership: Organization["membership"]; connected: boolean; platform: boolean; onClose: () => void }) {
  const { busy, send } = useAccessChange();
  const [source, setSource] = useState<string>(membership);
  const { form, problems } = useForm(async () => {
    if (source === membership) return onClose();
    const result = await send("source", `/api/v1/tenants/${encodeURIComponent(slug)}/membership-source`, { method: "PUT", body: { source } }, source === "github" ? "GitHub decides from now on. The members are being checked against it." : "Administrators decide from now on.");
    if (result.ok) return onClose();
    return { form: result.error.status === 409 ? `${slug} is not connected to an organization on GitHub yet. Connect it first.` : /github account/.test(result.error.message) ? "You would lock yourself out: link your own GitHub account first, on your account page." : why(result.error) };
  });
  return (
    <Dialog open onOpenChange={(open) => open || onClose()}>
      <DialogContent>
        <form {...form} className="flex flex-col gap-4">
          <DialogHeader>
            <DialogTitle>Who may join {slug}</DialogTitle>
          </DialogHeader>
          <Choices legend="Members" name="source" options={SOURCES} chosen={source} onChoose={setSource} />
          {source === "github" && membership === "app" ? (
            connected ? (
              <p className="text-muted-foreground">Whoever is not in the organization on GitHub, or has not linked their GitHub account here, loses access. Link your own first. Service accounts stay.</p>
            ) : (
              <p className="text-muted-foreground">
                This needs a connection to the organization on GitHub.{" "}
                <Link href={organizationHref(slug, "github")} className="text-foreground underline decoration-line-strong hover:decoration-current">
                  Connect it
                </Link>
              </p>
            )
          ) : source === "app" && membership === "github" ? (
            <p className="text-muted-foreground">Everybody who is a member now stays one, with the role they have. Changes on GitHub no longer reach this list.</p>
          ) : null}
          <p className="text-xs text-muted-foreground">
            Email domains whose people join by themselves are set for the whole deployment
            {platform ? (
              <>
                , under{" "}
                <Link href={platformHref("registration")} className="underline decoration-line-strong hover:text-foreground">
                  Registration
                </Link>
                .
              </>
            ) : (
              ", by a platform administrator."
            )}
          </p>
          {source === membership ? null : <ReasonQuestion />}
          <FormProblem>{problems.form}</FormProblem>
          <DialogFooter>
            <Button onClick={onClose}>Cancel</Button>
            <BusyButton type="submit" variant="primary" busy={busy === "source"} disabled={source === membership}>
              {busy === "source" ? "Saving…" : "Save"}
            </BusyButton>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
