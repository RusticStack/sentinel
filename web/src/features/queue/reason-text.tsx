import type { WaitReason } from "@/api/work";
import { Link } from "@/components/ui/link";
import { workerHref } from "@/lib/places";
import { wordsOf } from "./waiting";

/** Why a job waits, with every worker that is named a link to it. */
export const ReasonText = ({ of }: { of: WaitReason }) =>
  wordsOf(of).map(({ text, worker }, i) =>
    worker ? (
      <Link key={i} href={workerHref(worker)} className="underline decoration-line-strong underline-offset-3 hover:decoration-current">
        {text}
      </Link>
    ) : (
      text
    ),
  );
