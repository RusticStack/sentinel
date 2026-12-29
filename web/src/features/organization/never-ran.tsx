import type { ReactNode } from "react";
import type { PipelineState } from "@/api/sources";
import { buttonVariants } from "@/components/ui/button";
import { Empty } from "@/components/ui/empty";
import { Link } from "@/components/ui/link";
import { repositoryHref } from "@/lib/routes";
import { read } from "@/server/controller";
import { repositoryPath, standing } from "@/server/organizations";

const FILE = (name: string) => <code className="font-mono text-xs text-foreground">{name}</code>;

export const NoRunYet = () => (
  <Empty title="No runs yet" className="border-t">
    A push starts the first one, where the repository has a pipeline.
  </Empty>
);

/** Why a repository has no run, for whoever can do something about it. */
export async function NeverRan({ id, slug, name }: { id: string; slug: string; name: string }) {
  const { admin } = await standing(slug);
  const found = admin ? await read<PipelineState>(`${repositoryPath(slug, name)}/pipeline`) : null;
  if (!found?.ok) return <NoRunYet />;
  const { state, path, branch } = found.value;
  const say = (title: string, text: ReactNode, action?: string) => (
    <Empty
      title={title}
      className="border-t"
      action={
        action ? (
          <Link href={repositoryHref(id, "settings")} className={buttonVariants({ variant: "primary" })}>
            {action}
          </Link>
        ) : null
      }
    >
      {text}
    </Empty>
  );
  switch (state) {
    case "missing":
      return say("No pipeline yet", <>There is no {FILE(path)} on {branch}, so a push starts nothing.</>, "Write its pipeline");
    case "invalid":
      return say("The pipeline does not compile", <>{FILE(path)} on {branch} has a mistake, so a push starts nothing.</>, "See what is wrong");
    case "empty":
      return say("No commit yet", "After the first one, its settings offer a pipeline that fits.");
    default:
      return say("No runs yet", <>{FILE(path)} is on {branch}. The next push starts the first run.</>);
  }
}
