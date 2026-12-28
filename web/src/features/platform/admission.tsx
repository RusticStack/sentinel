"use client";
import { useState } from "react";
import type { AdmissionPolicy } from "@/api/administration";
import { SaveBar } from "@/components/form/save-bar";
import { useChange, why } from "@/components/form/use-change";
import { useForm } from "@/components/form/use-form";
import { ChoiceRow } from "./choice-row";

export function PolicyForm({ policy }: { policy: AdmissionPolicy }) {
  const { busy, send } = useChange();
  const [now, setNow] = useState(policy);
  const { form, problems, setProblems } = useForm(async () => {
    const result = await send("policy", "/api/v1/admin/policy", { method: "PUT", body: now }, "The policy is saved.");
    if (!result.ok) return { form: why(result.error) };
  });
  const changed = (Object.keys(policy) as (keyof AdmissionPolicy)[]).some((key) => now[key] !== policy[key]);
  const set = (key: keyof AdmissionPolicy) => (value: string) => setNow({ ...now, [key]: value } as AdmissionPolicy);
  return (
    <form {...form} aria-label="Registration policy">
      <ChoiceRow
        label="Who can get an account"
        name="registration"
        chosen={now.registration}
        onChoose={set("registration")}
        options={[
          { value: "closed", label: "Nobody new" },
          { value: "invite_only", label: "People with an invitation" },
          { value: "approval_required", label: "Anybody may apply", hint: "They can sign in once an administrator of the platform approves them." },
        ]}
      />
      <ChoiceRow
        label="Who can create organizations"
        name="tenant_creation"
        chosen={now.tenant_creation}
        onChoose={set("tenant_creation")}
        options={[
          { value: "super_admin_only", label: "Administrators of the platform" },
          { value: "approved_users", label: "Every approved account", hint: "They can also have a personal space." },
        ]}
      />
      <ChoiceRow
        label="Who can connect an organization to GitHub"
        name="installation_binding"
        chosen={now.installation_binding}
        onChoose={set("installation_binding")}
        options={[
          { value: "super_admin_only", label: "Administrators of the platform" },
          { value: "tenant_admins", label: "Administrators of that organization" },
        ]}
      />
      <SaveBar
        action="Save policy"
        changed={changed}
        busy={busy === "policy"}
        effect={now.registration === "closed" && policy.registration !== "closed" ? "Open invitations bring nobody in for as long as this holds. Accounts that exist stay." : undefined}
        problem={problems.form}
        onDiscard={() => {
          setNow(policy);
          setProblems({});
        }}
      />
    </form>
  );
}
