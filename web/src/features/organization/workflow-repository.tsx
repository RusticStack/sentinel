"use client";
import { useRouter } from "next/navigation";
import { useTransition } from "react";
import { NativeSelect } from "@/components/ui/native-select";
import { organizationHref } from "@/lib/places";

/** Whose workflows are read. Each look is a question to GitHub, so none is made before somebody asks. */
export function WorkflowRepository({ slug, names, chosen }: { slug: string; names: string[]; chosen: string | null }) {
  const router = useRouter();
  const [reading, start] = useTransition();
  return (
    <label className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
      <span className="text-muted-foreground">Workflows of</span>
      <NativeSelect value={chosen ?? ""} onChange={(event) => start(() => router.push(organizationHref(slug, "runner", { repo: event.target.value }), { scroll: false }))} className="w-full sm:w-72">
        {chosen ? null : <option value="">Choose a repository</option>}
        {names.map((name) => (
          <option key={name}>{name}</option>
        ))}
      </NativeSelect>
      <span role="status" className="text-muted-foreground">
        {reading ? "Asking GitHub…" : ""}
      </span>
    </label>
  );
}
