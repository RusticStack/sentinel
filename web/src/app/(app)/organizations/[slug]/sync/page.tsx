import { redirect } from "next/navigation";
import { organizationHref } from "@/lib/places";

/** The list of repositories says what waits for GitHub. */
export default async function SyncPage({ params }: PageProps<"/organizations/[slug]/sync">) {
  redirect(organizationHref((await params).slug, "repositories"));
}
