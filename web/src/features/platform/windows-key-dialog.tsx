"use client";
import { useState } from "react";
import { Field } from "@/components/form/field";
import { LastStep } from "@/components/form/last-step";
import { useChange } from "@/components/form/use-change";
import { useForm } from "@/components/form/use-form";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { NativeSelect } from "@/components/ui/native-select";
import { editionName, isKey, KEY_NAME, KEY_PATH } from "./windows-editions";

interface WindowsKeyDialogProps {
  editions: string[];
  onClose: () => void;
}

interface Typed {
  edition: string;
  key: string;
}

export default function WindowsKeyDialog({ editions, onClose }: WindowsKeyDialogProps) {
  const [typed, setTyped] = useState<Typed>({ edition: editions[0] ?? "", key: "" });
  const [last, setLast] = useState(false);
  const { send } = useChange();
  return (
    <Dialog open onOpenChange={(open) => open || onClose()}>
      <DialogContent key={last ? "last" : "first"}>
        {last ? (
          <LastStep
            title="Store this product key?"
            name={KEY_NAME}
            action="Store key"
            onBack={() => setLast(false)}
            onClose={onClose}
            onConfirm={async (proof) => {
              const result = await send("key", KEY_PATH, { method: "PUT", body: { ...typed, proof } }, "The key is stored.");
              return result.ok ? null : result.error;
            }}
          >
            It is for {editionName(typed.edition)} and replaces the one before, which nothing here can show again.
          </LastStep>
        ) : (
          <KeyForm
            editions={editions}
            typed={typed}
            onClose={onClose}
            onTyped={(typed) => {
              setTyped(typed);
              setLast(true);
            }}
          />
        )}
      </DialogContent>
    </Dialog>
  );
}

function KeyForm({ editions, typed, onClose, onTyped }: WindowsKeyDialogProps & { typed: Typed; onTyped: (typed: Typed) => void }) {
  const { form, problems } = useForm(async ({ edition, key }) => {
    if (!isKey(key ?? "")) return { key: "Enter five groups of five letters and digits, with a dash between them." };
    onTyped({ edition: edition ?? "", key: key!.trim() });
  });
  return (
    <form {...form} className="flex flex-col gap-4">
      <DialogHeader>
        <DialogTitle>Enter a product key</DialogTitle>
        <DialogDescription>It is stored sealed. Afterwards only its last group is shown.</DialogDescription>
      </DialogHeader>
      <Field label="Edition">
        {(wiring) => (
          <NativeSelect {...wiring} name="edition" defaultValue={typed.edition} className="w-full [&>select]:w-full">
            {editions.map((edition) => (
              <option key={edition} value={edition}>
                {editionName(edition)}
              </option>
            ))}
          </NativeSelect>
        )}
      </Field>
      <Field label="Product key" error={problems.key}>
        {(wiring) => <Input {...wiring} name="key" defaultValue={typed.key} autoComplete="off" autoCapitalize="characters" spellCheck={false} placeholder="XXXXX-XXXXX-XXXXX-XXXXX-XXXXX" className="font-mono" />}
      </Field>
      <DialogFooter>
        <Button onClick={onClose}>Cancel</Button>
        <Button type="submit" variant="primary">
          Continue
        </Button>
      </DialogFooter>
    </form>
  );
}
