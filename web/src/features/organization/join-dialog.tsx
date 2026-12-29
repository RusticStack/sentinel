"use client";
import { BusyButton } from "@/components/form/busy-button";
import { FormProblem } from "@/components/form/form-problem";
import { why } from "@/components/form/use-change";
import { useForm } from "@/components/form/use-form";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { ReasonQuestion, useAccessChange } from "./reason";
import { memberPath } from "./words";

/** Load it with `later`. */
export default function JoinDialog({ slug, me, onClose }: { slug: string; me: string; onClose: () => void }) {
  const { busy, send } = useAccessChange();
  const { form, problems } = useForm(async () => {
    const result = await send("join", memberPath(slug, me), { method: "PUT", body: { role: "admin" } }, `You are an administrator of ${slug}.`);
    if (!result.ok) return { form: why(result.error) };
    onClose();
  });
  return (
    <Dialog open onOpenChange={(open) => open || onClose()}>
      <DialogContent>
        <form {...form} className="flex flex-col gap-4">
          <DialogHeader>
            <DialogTitle>Join {slug}?</DialogTitle>
            <DialogDescription>You become an administrator of {slug} and see its repositories, runs and logs. Its administrators see you among the members.</DialogDescription>
          </DialogHeader>
          <ReasonQuestion />
          <FormProblem>{problems.form}</FormProblem>
          <DialogFooter>
            <Button onClick={onClose}>Cancel</Button>
            <BusyButton type="submit" variant="primary" busy={busy === "join"}>
              {busy === "join" ? "Joining…" : "Join"}
            </BusyButton>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
