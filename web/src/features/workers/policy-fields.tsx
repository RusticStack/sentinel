import { Field } from "@/ui/field";
import type { Problems } from "@/ui/form";
import type { PolicyField } from "./policy";

const FIELDS: { name: PolicyField; label: string; hint: string; mode: "decimal" | "numeric" | "text" }[] = [
  { name: "cpu", label: "Cores at most", hint: "Empty: all it has.", mode: "decimal" },
  { name: "memory", label: "Memory at most, GiB", hint: "Empty: all it has.", mode: "decimal" },
  { name: "disk", label: "Scratch disk at most, GiB", hint: "Empty: all it has.", mode: "decimal" },
  { name: "priority", label: "Priority", hint: "-100 to 100. Higher gets work first.", mode: "text" },
];

export function PolicyFields({ texts, problems }: { texts: Record<PolicyField, string>; problems: Problems }) {
  return (
    <div className="grid grid-cols-[repeat(auto-fill,minmax(9.5rem,1fr))] gap-4">
      {FIELDS.map(({ name, label, hint, mode }) => (
        <Field key={name} label={label} hint={hint} error={problems[name]}>
          {(wiring) => <input {...wiring} name={name} inputMode={mode} autoComplete="off" defaultValue={texts[name]} className="field" />}
        </Field>
      ))}
    </div>
  );
}

export const textsOf = (values: Record<string, string>) =>
  Object.fromEntries(FIELDS.map(({ name }) => [name, values[name] ?? ""])) as Record<PolicyField, string>;
