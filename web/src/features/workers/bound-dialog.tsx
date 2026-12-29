"use client";
import { BusyButton } from "@/components/form/busy-button";
import { Field } from "@/components/form/field";
import { FormProblem } from "@/components/form/form-problem";
import { useChange, why } from "@/components/form/use-change";
import { type Problems, useForm } from "@/components/form/use-form";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { InputGroup, InputGroupInput } from "@/components/ui/input-group";
import { boundWords } from "./bound-words";

export interface Bound {
  /** Where the change is sent. */
  path: string;
  /** The pool or the repository. */
  name: string;
  percent: number | null;
  /** For a repository: without a value of its own it has what its pools say. */
  optional?: boolean;
}

export default function BoundDialog({ path, name, percent, optional, onClose }: Bound & { onClose: () => void }) {
  const { busy, send } = useChange();
  const { form, problems } = useForm(async (values): Promise<Problems | void> => {
    const typed = (values.percent ?? "").trim().replace(/\s*%$/, "");
    const chosen = optional && !typed ? null : Number(typed);
    if (chosen !== null && !(typed && Number.isInteger(chosen) && chosen >= 1 && chosen <= 100)) return { percent: "Enter a whole number from 1 to 100." };
    const result = await send("bound", path, { method: "PUT", body: { percent: chosen } }, chosen === null ? `${name} may use what its pools allow.` : `${optional ? name : `One repository in ${name}`} may use ${boundWords(chosen)}.`);
    return result.ok ? onClose() : { form: why(result.error) };
  });
  return (
    <Dialog open onOpenChange={(open) => open || onClose()}>
      <DialogContent>
        <form {...form} className="flex flex-col gap-4">
          <DialogHeader>
            <DialogTitle>{optional ? `What ${name} may use` : `What one repository may use of ${name}`}</DialogTitle>
            <DialogDescription>So much of each worker's cores and memory its jobs hold together, and the rest is free for whoever comes next. A single larger job runs when nothing else of its repository does.</DialogDescription>
          </DialogHeader>
          <Field label="At most" hint={`${optional ? "Empty: what the pool says. " : ""}100 switches it off. The rest stays idle while nobody else needs it.`} error={problems.percent}>
            {(wiring) => (
              <InputGroup>
                <InputGroupInput {...wiring} name="percent" inputMode="numeric" autoComplete="off" defaultValue={percent ?? ""} />%
              </InputGroup>
            )}
          </Field>
          <FormProblem>{problems.form}</FormProblem>
          <DialogFooter>
            <Button onClick={onClose}>Cancel</Button>
            <BusyButton type="submit" variant="primary" busy={busy === "bound"}>
              Save
            </BusyButton>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
