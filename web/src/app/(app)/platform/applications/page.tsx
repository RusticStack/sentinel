import type { Metadata } from "next";
import { Load } from "@/components/page/load";
import { TableSkeleton } from "@/components/table/skeleton";
import { Empty } from "@/components/ui/empty";
import { Link } from "@/components/ui/link";
import { ApplicationTable } from "@/features/platform/applications";
import { APPLICATIONS, applicationsOf, PlatformPage } from "@/features/platform/page";
import { platformHref } from "@/lib/places";

export const metadata: Metadata = { title: "Applications" };

export default function ApplicationsPage() {
  return (
    <PlatformPage section="applications" title="Applications" facts="People who registered and wait for your approval. An approved account can sign in, but belongs to no organization yet." skeleton={<TableSkeleton label="Reading the applications" rows={4} columns={3} />}>
      {() => List()}
    </PlatformPage>
  );
}

async function List() {
  return (
    <Load of={await applicationsOf()} what="the applications">
      {({ pending }) =>
        pending.length ? (
          <>
            <ApplicationTable pending={pending} />
            {pending.length === APPLICATIONS ? <p className="px-(--gutter) py-3 text-muted-foreground">Only the first {APPLICATIONS} are shown. The next follow as you decide.</p> : null}
          </>
        ) : (
          <Empty title="Nobody is waiting" className="border-t">
            Whether people can apply is set under{" "}
            <Link href={platformHref("registration")} className="text-foreground underline decoration-line-strong hover:decoration-current">
              Registration
            </Link>
            .
          </Empty>
        )
      }
    </Load>
  );
}
