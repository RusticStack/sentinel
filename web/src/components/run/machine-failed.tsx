import type { Run } from "@/api/types";
import { Link } from "@/components/ui/link";
import type { FailureGroup } from "@/features/runs/failures";
import { MACHINE } from "@/features/runs/machine";
import { troubleOf } from "@/features/runs/trouble";
import { words } from "@/lib/format";
import { organizationHref } from "@/lib/places";

const DETAIL = "mt-1.5 line-clamp-6 font-mono text-xs leading-5 whitespace-pre-wrap text-muted-foreground [font-size-adjust:ch-width_0.6] [overflow-wrap:anywhere]";

/** Why a job ended that did not fail by itself: it could not begin, or lost its worker. */
export default function MachineFailed({ run, group: { reason, failure_class }, title }: { run: Run; group: FailureGroup; /** Where nothing more precise is known. */ title: string }) {
  const trouble = troubleOf(reason?.message);
  const detail = trouble ? trouble.detail : reason?.message;
  return (
    <section aria-label="Why it failed" className="border-b bg-warn-tint px-(--gutter) py-3">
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
