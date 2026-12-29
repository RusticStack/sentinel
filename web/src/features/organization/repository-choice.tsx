import { type ReactNode, useState } from "react";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";

const FILTERED_FROM = 12;

export const byName = (a: string, b: string) => a.localeCompare(b, "en", { numeric: true });

interface RepositoryChoiceProps {
  names: string[];
  chosen: ReadonlySet<string>;
  onChoose: (next: ReadonlySet<string>) => void;
  /** Cannot be changed here. */
  fixed?: (repo: string) => boolean;
  note?: (repo: string) => ReactNode;
}

/** Some of an organization's repositories: found by name, one by one or all that match. */
export function RepositoryChoice({ names, chosen, onChoose, fixed, note }: RepositoryChoiceProps) {
  const [text, setText] = useState("");
  const shown = names.filter((repo) => repo.toLowerCase().includes(text.trim().toLowerCase()));
  const open = shown.filter((repo) => !fixed?.(repo));
  const on = open.filter((repo) => chosen.has(repo)).length;
  const choose = (repos: string[], yes: boolean) => {
    const next = new Set(chosen);
    for (const repo of repos) {
      if (yes) next.add(repo);
      else next.delete(repo);
    }
    onChoose(next);
  };
  return (
    <>
      {names.length >= FILTERED_FROM ? <Input type="search" aria-label="Find a repository" placeholder="Find a repository" value={text} onChange={(event) => setText(event.target.value)} autoComplete="off" spellCheck={false} /> : null}
      <div className="overflow-hidden rounded-md border">
        {open.length > 1 ? (
          <label className="flex min-h-9 cursor-pointer items-center gap-2.5 border-b bg-well px-3 text-xs text-muted-foreground hover:text-foreground pointer-coarse:min-h-10">
            <Checkbox
              ref={(box) => {
                if (box) box.indeterminate = on > 0 && on < open.length;
              }}
              checked={on === open.length}
              onChange={() => choose(open, on < open.length)}
            />
            {text.trim() ? "These" : "All"} {open.length}
          </label>
        ) : null}
        <ul className="max-h-72 divide-y overflow-auto" aria-label="Repositories">
          {shown.map((repo) => (
            <li key={repo}>
              <label className="flex min-h-9 cursor-pointer items-center gap-2.5 px-3 py-1.5 hover:bg-muted pointer-coarse:min-h-10">
                <Checkbox checked={chosen.has(repo)} disabled={fixed?.(repo)} onChange={(event) => choose([repo], event.target.checked)} />
                <span className="min-w-0 flex-1 break-all">{repo}</span>
                {note?.(repo)}
              </label>
            </li>
          ))}
          {shown.length ? null : <li className="px-3 py-2.5 text-muted-foreground">No repository matches.</li>}
        </ul>
      </div>
    </>
  );
}
