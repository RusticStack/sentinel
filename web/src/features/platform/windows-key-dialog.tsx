"use client";
import { useEffect } from "react";
import { BusyButton } from "@/components/form/busy-button";
import { Field } from "@/components/form/field";
import { FormProblem } from "@/components/form/form-problem";
import { useChange, why } from "@/components/form/use-change";
import { useForm } from "@/components/form/use-form";
import { useWholeProof, WithProof } from "@/components/form/whole-proof";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { NativeSelect } from "@/components/ui/native-select";
import { editionName, isKey, KEY_PATH } from "./windows-editions";

interface WindowsKeyDialogProps {
  editions: string[];
  onClose: () => void;
}

export default function WindowsKeyDialog({ editions, onClose }: WindowsKeyDialogProps) {
  return (
    <Dialog open onOpenChange={(open) => open || onClose()}>
      <DialogContent>
        <WithProof onClose={onClose} form={(needs) => <KeyForm {...needs} editions={editions} onClose={onClose} />}>
          <DialogHeader>
            <DialogTitle>Enter a product key</DialogTitle>
            <DialogDescription>It is stored sealed and replaces the one before. Afterwards only its last group is shown.</DialogDescription>
          </DialogHeader>
        </WithProof>
      </DialogContent>
    </Dialog>
  );
}

function KeyForm({ editions, password, code, onClose }: WindowsKeyDialogProps & { password: boolean; code: boolean }) {
  const { send } = useChange();
  const proof = useWholeProof({ password, code });
  const { form, busy, problems } = useForm(async (typed) => {
    if (!isKey(typed.key ?? "")) return { key: "Enter five groups of five letters and digits, with a dash between them." };
    const missing = proof.missing(typed);
    if (missing) return missing;
    const body = { edition: typed.edition, key: typed.key!.trim(), ...proof.body(typed) };
    const result = await send("key", KEY_PATH, { method: "PUT", body }, "The key is stored.");
    if (result.ok) return onClose();
    return proof.refused(result.error) ?? { form: why(result.error) };
  });
  // The dialog opened before it knew what to ask for.
  useEffect(() => form.ref.current?.querySelector<HTMLSelectElement>("[name=edition]")?.focus(), [form.ref]);
  return (
    <form {...form} className="flex flex-col gap-4">
      <Field label="Edition">
        {(wiring) => (
          <NativeSelect {...wiring} name="edition" className="w-full [&>select]:w-full">
            {editions.map((edition) => (
              <option key={edition} value={edition}>
                {editionName(edition)}
              </option>
            ))}
          </NativeSelect>
        )}
      </Field>
      <Field label="Product key" error={problems.key}>
        {(wiring) => <Input {...wiring} name="key" autoComplete="off" autoCapitalize="characters" spellCheck={false} placeholder="XXXXX-XXXXX-XXXXX-XXXXX-XXXXX" className="font-mono" />}
      </Field>
      {proof.fields(problems)}
      <FormProblem>{problems.form}</FormProblem>
      <DialogFooter>
        <Button onClick={onClose}>Cancel</Button>
        <BusyButton type="submit" variant="primary" busy={busy}>
          Store key
        </BusyButton>
      </DialogFooter>
    </form>
  );
}
