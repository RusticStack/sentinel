import type { Grant } from "@/api/types";

/** The controller knows an app by its client: a name of its own, or the address of the page that describes it. */
export function appName({ name, client_id }: Pick<Grant, "name" | "client_id">): string {
  if (name) return name;
  if (client_id === "sentinel-cli") return "Sentinel command line";
  try {
    return new URL(client_id).host;
  } catch {
    return client_id;
  }
}
