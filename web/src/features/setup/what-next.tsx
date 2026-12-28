import type { Route } from "next";
import { Phase } from "@/components/page/phase";
import { buttonVariants } from "@/components/ui/button";
import { Link } from "@/components/ui/link";
import { addRepositoriesHref, organizationHref } from "@/lib/places";

/** What a deployment still needs before its first run, in the order that works. */
export function WhatNext({ organization }: { organization: string | null }) {
  const steps: { title: string; text: string; href: Route; action: string }[] = [
    {
      title: "Connect GitHub",
      text: `Pushes and pull requests then start runs, and results appear on commits. You create a GitHub App and install it on ${organization ? `the GitHub organization that belongs to ${organization}` : "a GitHub organization"}.`,
      href: organization ? organizationHref(organization, "github") : "/setup/github",
      action: "Connect GitHub",
    },
    { title: "Add a worker", text: "A machine that does the jobs. Until there is one, runs wait in the queue.", href: "/workers/add", action: "Add a worker" },
    organization
      ? { title: "Add a repository", text: "From GitHub or any other Git server. Its pipeline is the file .sentinel.yml.", href: addRepositoriesHref(organization), action: "Add a repository" }
      : { title: "Create an organization", text: "Repositories and their runs belong to one.", href: "/organizations", action: "See organizations" },
  ];
  return (
    <Phase title="Sentinel is ready" lead="Three things are left before the first run.">
      <ol className="border-t">
        {steps.map(({ title, text, href, action }, i) => (
          <li key={title} className="flex flex-wrap items-center gap-x-6 gap-y-2.5 border-b py-3">
            <div className="min-w-0 flex-1 basis-64">
              <h2 className="font-medium">{title}</h2>
              <p className="text-muted-foreground">{text}</p>
            </div>
            <Link href={href} className={buttonVariants({ variant: i ? "secondary" : "primary", className: "min-w-36" })}>
              {action}
            </Link>
          </li>
        ))}
      </ol>
      <Link href="/" className="self-start text-muted-foreground underline decoration-line-strong transition-colors hover:text-foreground hover:decoration-current">
        Go to the overview
      </Link>
    </Phase>
  );
}
