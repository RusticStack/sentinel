"use client";
import { useEffect, useState } from "react";
import type { HostPolicy, HostView } from "@/api/administration";
import { FormRow } from "@/components/form/form-row";
import { SaveBar } from "@/components/form/save-bar";
import { useChange, why } from "@/components/form/use-change";
import { type Problems, useForm } from "@/components/form/use-form";
import { Section } from "@/components/page/section";
import { Input } from "@/components/ui/input";
import { cores } from "@/lib/amounts";
import { bytes } from "@/lib/format";
import { type PolicyField, policyTexts, readPolicy } from "./policy";

export const FIELDS: { name: PolicyField; label: string; hint: string; unit: string | null; mode: "decimal" | "text" }[] = [
  { name: "cpu", label: "Cores", hint: "At most this many for jobs. Empty: all it has.", unit: null, mode: "decimal" },
  { name: "memory", label: "Memory", hint: "At most this much for jobs. Empty: all it has.", unit: "GiB", mode: "decimal" },
  { name: "disk", label: "Scratch disk", hint: "At most this much for jobs. Empty: all it has.", unit: "GiB", mode: "decimal" },
  // The keyboard for numbers has no minus on every phone.
  { name: "priority", label: "Priority", hint: "-100 to 100. A higher one gets work first.", unit: null, mode: "text" },
];
export const textsOf = (values: Record<string, string>) => Object.fromEntries(FIELDS.map(({ name }) => [name, values[name] ?? ""])) as Record<PolicyField, string>;

/** How much of a machine jobs may use. */
export function Limits({ id, name, host, onSaved }: { id: string; name: string; host: HostView; onSaved: () => void }) {
  const { approved, reported } = host;
  const { busy, send } = useChange();
  const { form, problems, setProblems } = useForm(submit);
  const [changed, setChanged] = useState(false);
  const has: Partial<Record<PolicyField, string>> = { cpu: cores(reported.cpu_millis), memory: bytes(reported.memory_bytes), disk: reported.disk_bytes ? bytes(reported.disk_bytes) : undefined };
  const texts = policyTexts(approved);

  async function submit(values: Record<string, string>): Promise<Problems | void> {
    const { policy, problems: wrong } = readPolicy(textsOf(values), approved);
    if (Object.keys(wrong).length) return wrong;
    const result = await send<HostView>("policy", `/api/v1/admin/workers/${id}/policy`, { method: "PUT", body: policy }, `The limits of ${name} are saved.`);
    if (!result.ok) return { form: why(result.error) };
    setChanged(false);
    onSaved();
  }
  const differs = (target: HTMLFormElement) => {
    const now = textsOf(Object.fromEntries(new FormData(target)) as Record<string, string>);
    setChanged(FIELDS.some((field) => now[field.name].trim() !== texts[field.name]));
  };
  // The page shows the form before this script has come, and something may be typed by then.
  // biome-ignore lint/correctness/useExhaustiveDependencies: once, on arrival
  useEffect(() => differs(form.ref.current!), []);

  return (
    <Section title="Limits">
      <form {...form} aria-label={`Limits of ${name}`} onInput={(event) => differs(event.currentTarget)}>
        {/* Filled anew when somebody else's change arrives. */}
        <div key={JSON.stringify(approved)}>
          {FIELDS.map((field) => (
            <FormRow key={field.name} label={field.label} hint={field.hint} error={problems[field.name]} applies={has[field.name] ? `The machine has ${has[field.name]}.` : undefined}>
              {(wiring) => (
                <>
                  <Input {...wiring} name={field.name} inputMode={field.mode} autoComplete="off" defaultValue={texts[field.name]} className="max-w-28" />
                  {field.unit ? <span className="text-muted-foreground">{field.unit}</span> : null}
                </>
              )}
            </FormRow>
          ))}
        </div>
        <SaveBar
          action="Save limits"
          changed={changed}
          busy={busy === "policy"}
          problem={problems.form}
          effect="Jobs that run go on. New ones start within the new limits."
          onDiscard={() => {
            form.ref.current?.reset();
            setProblems({});
            setChanged(false);
          }}
        />
      </form>
    </Section>
  );
}
