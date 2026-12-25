import type { Metadata } from "next";
import type { AdmissionPolicy } from "@/api/administration";
import { PolicyForm } from "@/features/platform/admission";
import { read, required } from "@/server/controller";
import { Load } from "@/ui/load";
import { Part } from "@/ui/page";

export const metadata: Metadata = { title: "Registration" };

export default async function RegistrationPage() {
  const policy = await required(await read<AdmissionPolicy>("/api/v1/admin/policy"));
  return (
    <Part title="Registration" lead="Who gets in, and what they may set up by themselves.">
      <Load of={policy} what="the registration policy">
        {(value) => <PolicyForm key={JSON.stringify(value)} policy={value} />}
      </Load>
    </Part>
  );
}
