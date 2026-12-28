"use client";
import { useState } from "react";
import type { OpenedPullRequest, PipelineState } from "@/api/sources";
import { BusyButton } from "@/components/form/busy-button";
import { FormProblem } from "@/components/form/form-problem";
import { useChange, why } from "@/components/form/use-change";
import { CopyButton } from "@/components/run/copy-button";
import { buttonVariants } from "@/components/ui/button";
import { ExternalLinkIcon, TriangleAlertIcon } from "@/components/ui/icons";
import { Link } from "@/components/ui/link";
import { NativeSelect } from "@/components/ui/native-select";
import { Textarea } from "@/components/ui/textarea";
import { workersHref } from "@/lib/places";

/** GitHub refuses an address longer than this. The file is then pasted by hand. */
const LONGEST_LINK = 7000;

/** Offers a pipeline that fits the repository. What is sent is what the person sees, changed or not. */
export function FirstPipeline({ slug, name, platform, of: { starters, path, branch, network, new_file_url, pull_request } }: { slug: string; name: string; /** The reader may add workers. */ platform: boolean; of: PipelineState }) {
  const { busy, send } = useChange();
  const [id, setId] = useState(starters[0]?.id);
  const starter = starters.find((each) => each.id === id);
  const [text, setText] = useState(starter?.text ?? "");
  const [problem, setProblem] = useState<string | null>(null);
  const [opened, setOpened] = useState<OpenedPullRequest["pull_request"] | null>(null);
  if (!starter) return null;
  const filled = new_file_url && `${new_file_url}&value=${encodeURIComponent(text)}`;
  const link = filled && filled.length <= LONGEST_LINK ? filled : new_file_url;
  const allowed = pull_request?.allowed === true;

  async function open() {
    setProblem(null);
    const result = await send<OpenedPullRequest>("open", `/api/v1/tenants/${encodeURIComponent(slug)}/repos/${encodeURIComponent(name)}/pipeline/pull-request`, { body: { text } });
    if (result.ok) return setOpened(result.value.pull_request);
    setProblem(
      {
        branch_changed: "Somebody else has committed to the branch sentinel/first-pipeline, so it was left alone. Merge or delete it on GitHub first.",
        exists: "The default branch has a pipeline file by now. Reload the page.",
        permissions: "The App may not open pull requests here. Create the file on GitHub instead.",
      }[String(result.error.details?.reason)] ?? why(result.error),
    );
  }

  return (
    <div className="flex flex-col gap-3 px-(--gutter) pb-5">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        <label htmlFor="starter" className="text-muted-foreground">
          Start with
        </label>
        <NativeSelect
          id="starter"
          small
          value={id}
          onChange={(event) => {
            setId(event.target.value);
            setText(starters.find((each) => each.id === event.target.value)?.text ?? "");
            setProblem(null);
          }}
        >
          {starters.map((each) => (
            <option key={each.id} value={each.id}>
              {each.title}
            </option>
          ))}
        </NativeSelect>
        {starter.because ? (
          <span className="text-xs text-muted-foreground">
            because of <code className="font-mono">{starter.because}</code>
          </span>
        ) : null}
        <CopyButton text={text} size="sm" variant="ghost" className="-mr-2.5 ml-auto">
          Copy<span className="sr-only"> the pipeline</span>
        </CopyButton>
      </div>
      <Textarea aria-label={`Contents of ${path}`} value={text} onChange={(event) => setText(event.target.value)} autoCapitalize="none" autoCorrect="off" spellCheck={false} className="max-h-120 bg-well! px-3! py-2.5! font-mono text-xs! leading-5 whitespace-pre" />
      {starter.needs_network && !network && /\begress\b/.test(text) ? (
        <p className="flex items-start gap-2.5 text-muted-foreground">
          <TriangleAlertIcon className="mt-0.5 size-4 shrink-0 text-warn" />
          <span>
            <span className="font-medium text-foreground">No worker allows its jobs the network yet, so this would wait.</span> It downloads dependencies.{" "}
            {platform ? (
              <>
                <Link href="/workers/add" className="text-foreground underline decoration-line-strong hover:decoration-current">
                  Add a worker
                </Link>{" "}
                that allows it, or set <code className="font-mono text-xs text-foreground">job_network = &quot;egress&quot;</code> on{" "}
                <Link href={workersHref(slug)} className="text-foreground underline decoration-line-strong hover:decoration-current">
                  one you have
                </Link>
                .
              </>
            ) : (
              <>
                A platform administrator can allow it on{" "}
                <Link href={workersHref(slug)} className="text-foreground underline decoration-line-strong hover:decoration-current">
                  a worker
                </Link>
                .
              </>
            )}
          </span>
        </p>
      ) : null}
      <FormProblem>{problem}</FormProblem>
      <div role="status" className="empty:hidden">
        {opened ? (
          <p>
            <a href={opened.url} className="font-medium underline decoration-line-strong">
              Pull request #{opened.number}
            </a>{" "}
            {opened.state === "opened" ? "is open" : "has the new text"}. Its first run starts by itself.
          </p>
        ) : null}
      </div>
      <div className="flex flex-wrap items-center gap-2">
        {allowed ? (
          <BusyButton variant="primary" busy={busy === "open"} onClick={open}>
            {busy === "open" ? "Opening…" : opened ? "Update the pull request" : "Open a pull request"}
          </BusyButton>
        ) : null}
        {link ? (
          <a href={link} target="_blank" rel="noreferrer" className={buttonVariants({ variant: allowed ? "ghost" : "primary" })}>
            Commit it on GitHub
            <ExternalLinkIcon />
          </a>
        ) : null}
        {allowed || link ? null : (
          <p className="text-muted-foreground">
            Commit it as <code className="font-mono text-xs text-foreground">{path}</code> to {branch}, and the first run starts with that push.
          </p>
        )}
      </div>
    </div>
  );
}
