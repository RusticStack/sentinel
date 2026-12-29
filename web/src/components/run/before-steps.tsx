import type { ReactNode } from "react";
import type { Run } from "@/api/types";
import { Link } from "@/components/ui/link";
import type { FailureGroup } from "@/features/runs/failures";
import { MACHINE } from "@/features/runs/machine";
import { troubleOf } from "@/features/runs/trouble";
import { words } from "@/lib/format";
import { organizationHref } from "@/lib/places";
import { cn } from "@/lib/utils";

const DETAIL = "mt-1.5 line-clamp-6 font-mono text-xs leading-5 whitespace-pre-wrap text-muted-foreground [font-size-adjust:ch-width_0.6] [overflow-wrap:anywhere]";

interface BeforeStepsProps {
  run: Run;
  group: FailureGroup;
  /** Of a job its worker failed, where nothing more precise is known. */
  title?: string;
  /** Of a job that failed by itself, where nothing more precise is known. */
  children?: ReactNode;
}

/** Why a job ended that no step ended: it could not begin, or lost its worker. */
export default function BeforeSteps({ run, group: { reason, failure_class }, title, children }: BeforeStepsProps) {
  const trouble = troubleOf(reason?.message);
  if (!trouble && children) return children;
  const detail = trouble ? trouble.detail : reason?.message;
  return (
    <section aria-label="Why it failed" className={cn("border-b px-(--gutter) py-3", children ? "border-fail-line bg-fail-tint" : "bg-warn-tint")}>
      <h3 className="text-lg [overflow-wrap:anywhere]">{trouble?.title ?? title}</h3>
      <p className="mt-0.5 text-muted-foreground">
        {trouble?.remedy ?? (failure_class && MACHINE[failure_class]) ?? (failure_class ? `${words(failure_class)}.` : "Nothing more is known.")}
        {trouble?.secrets ? (
          <>
            {" "}
            <Link href={organizationHref(run.repository.tenant, "secrets", { repo: run.repository.name })} className="text-foreground underline decoration-line-strong underline-offset-3 hover:decoration-current">
              Open the secrets
            </Link>
          </>
        ) : null}
      </p>
      {detail ? <p className={DETAIL}>{detail}</p> : null}
    </section>
  );
}
