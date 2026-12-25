import type { Route } from "next";
import Form from "next/form";
import type { Tenant } from "@/api/types";
import { buttonLook } from "@/ui/button";
import { Field } from "@/ui/field";

/** Narrows a page about all of the reader's organizations to one. Left out when there is nothing to choose from. */
export function ChooseOrganization({ action, all, one }: { action: Route; all: Tenant[]; one: string | undefined }) {
  if (all.length < 2) return null;
  return (
    <Form action={action} className="flex items-end gap-3">
      <Field label="Organization" className="w-full max-w-56">
        {(wiring) => (
          <select key={one} {...wiring} name="org" defaultValue={one ?? ""} className="field">
            <option value="">All of yours</option>
            {all.map(({ slug }) => (
              <option key={slug}>{slug}</option>
            ))}
          </select>
        )}
      </Field>
      <button type="submit" className={buttonLook()}>
        Show
      </button>
    </Form>
  );
}
