"use client";
import type { SubmitEvent } from "react";
import type { AdmissionPolicy } from "@/api/administration";
import { Button } from "@/ui/button";
import { useProblems } from "@/ui/problems";
import { Choices, Form } from "@/ui/form-parts";
import { useChange, why } from "@/ui/use-change";

export function PolicyForm({ policy }: { policy: AdmissionPolicy }) {
  const { busy, send } = useChange();
  const { form, problems, show } = useProblems<never>();

  async function submit(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    const body = Object.fromEntries(new FormData(event.currentTarget));
    const result = await send("policy", "/api/v1/admin/policy", { method: "PUT", body }, "The policy is saved.");
    show(result.ok ? {} : { form: why(result.error) });
  }

  return (
    <Form ref={form} label="Registration policy" onSubmit={submit} error={problems.form}>
      <Choices
        legend="Who can get an account"
        name="registration"
        chosen={policy.registration}
        options={[
          { value: "closed", label: "Nobody new" },
          { value: "invite_only", label: "People with an invitation" },
          { value: "approval_required", label: "Anybody may apply", hint: "They can sign in once an administrator of the platform approves them." },
        ]}
      />
      <Choices
        legend="Who can create organizations"
        name="tenant_creation"
        chosen={policy.tenant_creation}
        options={[
          { value: "super_admin_only", label: "Administrators of the platform" },
          { value: "approved_users", label: "Every approved account", hint: "They can also have a personal space." },
        ]}
      />
      <Choices
        legend="Who can connect a GitHub App installation to an organization"
        name="installation_binding"
        chosen={policy.installation_binding}
        options={[
          { value: "super_admin_only", label: "Administrators of the platform" },
          { value: "tenant_admins", label: "Administrators of that organization" },
        ]}
      />
      <Button type="submit" look="primary" busy={busy === "policy"}>
        {busy === "policy" ? "Saving…" : "Save policy"}
      </Button>
    </Form>
  );
}
