"use client";
import { useEffect, useState } from "react";
import type { Access, MemberAccess, Role } from "@/api/administration";
import { get } from "@/api/browser";
import { type Loaded, loaded } from "@/api/loaded";
import type { Repositories } from "@/api/types";
import { BusyButton } from "@/components/form/busy-button";
import { Choices } from "@/components/form/choices";
import { FormProblem } from "@/components/form/form-problem";
import { toast } from "@/components/form/messages";
import { why } from "@/components/form/use-change";
import { Load } from "@/components/page/load";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { count } from "@/lib/format";
import { ReasonQuestion, useAccessChange } from "./reason";
import { accessWords } from "./words";

/** Pages of 100 read for one list. */
const PAGES = 20;
const FILTERED_FROM = 12;
const LEVELS: { value: string; label: string; hint: string; access: Access[] }[] = [
  { value: "run", label: "Read and run", hint: "Sees runs, logs and artifacts, and starts, cancels and repeats runs.", access: ["read", "run"] },
  { value: "read", label: "Read", hint: "Sees runs, logs and artifacts.", access: ["read"] },
];

interface Given {
  names: string[];
  has: Map<string, MemberAccess["repositories"][number]>;
}

async function every<P extends { next: string | null }>(path: string, signal: AbortSignal, take: (page: P) => void): Promise<Loaded<true>> {
  let after: string | null = null;
  for (let i = 0; i < PAGES; i++) {
    const page: Loaded<P> = await get<P>(`${path}${after ? `?after=${encodeURIComponent(after)}` : ""}`, signal);
    if (!page.ok) return page;
    take(page.value);
    after = page.value.next;
    if (!after) break;
  }
  return loaded(true);
}

/** Which repositories somebody sees. One question for all of them: a new coworker is not given thirty pages one by one. */
export default function GiveRepositories({ slug, user, name, role, onClose }: { slug: string; user: string; name: string; role: Role; onClose: () => void }) {
  const [given, setGiven] = useState<Loaded<Given> | null>(null);
  const [asked, setAsked] = useState(0);
  useEffect(() => {
    const stop = new AbortController();
    const tenant = `/api/v1/tenants/${encodeURIComponent(slug)}`;
    const [names, has]: [string[], Given["has"]] = [[], new Map()];
    Promise.all([
      every<Repositories>(`${tenant}/repos`, stop.signal, ({ repos }) => names.push(...repos.map((each) => each.name))),
      every<MemberAccess>(`${tenant}/members/${user}/access`, stop.signal, ({ repositories }) => {
        for (const each of repositories) if (each.access.length) has.set(each.name, each);
      }),
    ]).then(
      ([repos, access]) => setGiven(!repos.ok ? repos : !access.ok ? access : loaded({ names: names.sort((a, b) => a.localeCompare(b, "en", { numeric: true })), has })),
      () => {},
    );
    return () => stop.abort();
  }, [slug, user, asked]);
  return (
    <Dialog open onOpenChange={(open) => open || onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Repositories of {name}</DialogTitle>
          <DialogDescription>Only these exist for {name}. The others in {slug} are not even listed.</DialogDescription>
        </DialogHeader>
        {given ? (
          <Load of={given} what={`what ${name} was given`} inside onRetry={() => setAsked((n) => n + 1)}>
            {(value) => <Question {...value} slug={slug} user={user} name={name} role={role} onClose={onClose} />}
          </Load>
        ) : (
          <div role="status">
            <span className="sr-only">Reading what they were given</span>
            <Skeleton className="h-60" />
          </div>
        )}
      </DialogContent>
    </Dialog>
  );
}

function Question({ slug, user, name, role, names, has, onClose }: Given & { slug: string; user: string; name: string; role: Role; onClose: () => void }) {
  const { busy, sendEach } = useAccessChange();
  const [chosen, setChosen] = useState<ReadonlySet<string>>(new Set(has.keys()));
  const [level, setLevel] = useState(role === "reader" ? "read" : "run");
  const [text, setText] = useState("");
  const [problem, setProblem] = useState<string | null>(null);
  // GitHub decides about these, and would give them back.
  const fixed = (repo: string) => has.get(repo)?.source === "github";
  const shown = names.filter((repo) => repo.toLowerCase().includes(text.trim().toLowerCase()));
  const open = shown.filter((repo) => !fixed(repo));
  const on = open.filter((repo) => chosen.has(repo)).length;
  const added = names.filter((repo) => chosen.has(repo) && !has.has(repo));
  const gone = [...has.keys()].filter((repo) => !chosen.has(repo));
  const choose = (repos: string[], yes: boolean) => {
    const next = new Set(chosen);
    for (const repo of repos) {
      if (yes) next.add(repo);
      else next.delete(repo);
    }
    setChosen(next);
  };
  async function save() {
    setProblem(null);
    const access = LEVELS.find(({ value }) => value === level)!.access;
    const path = (repo: string) => `/api/v1/tenants/${encodeURIComponent(slug)}/repos/${encodeURIComponent(repo)}/grants/${user}`;
    const changes = [...added.map((repo) => ({ repo, access })), ...gone.map((repo) => ({ repo, access: [] }))];
    const { made, fault } = await sendEach(
      "give",
      changes.map(({ repo, access }) => [{ path: path(repo), options: { method: "PUT", body: { access } } }]),
    );
    if (fault) return setProblem(`${made ? `${made} of ${changes.length} changes were made, the rest not.` : "Nothing changed."} ${why(fault)}`);
    toast("done", chosen.size ? `${name} sees ${chosen.size === names.length ? "all " : ""}${count(chosen.size, "repository", "repositories")}.` : `${name} sees no repository any more.`);
    onClose();
  }

  if (!names.length) return <p className="text-muted-foreground">{slug} has no repository yet.</p>;
  return (
    <form
      noValidate
      className="flex flex-col gap-4"
      onSubmit={(event) => {
        event.preventDefault();
        void save();
      }}
    >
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
                <Checkbox checked={chosen.has(repo)} disabled={fixed(repo)} onChange={(event) => choose([repo], event.target.checked)} />
                <span className="min-w-0 flex-1 break-all">{repo}</span>
                {has.has(repo) ? (
                  <span className="shrink-0 text-xs text-muted-foreground">
                    {accessWords(has.get(repo)!.access)}
                    {fixed(repo) ? ", from GitHub" : ""}
                  </span>
                ) : null}
              </label>
            </li>
          ))}
          {shown.length ? null : <li className="px-3 py-2.5 text-muted-foreground">No repository matches.</li>}
        </ul>
      </div>
      {role !== "reader" && added.length ? <Choices legend={has.size ? `In the ${count(added.length, "new one")}` : "There they may"} name="level" options={LEVELS} chosen={level} onChoose={setLevel} /> : null}
      {gone.length ? <p className="text-warn">{name} loses {gone.length === 1 ? gone[0] : count(gone.length, "repository", "repositories")}, with the runs and logs there.</p> : null}
      <ReasonQuestion />
      <FormProblem>{problem}</FormProblem>
      <DialogFooter>
        <Button onClick={onClose}>Cancel</Button>
        <BusyButton type="submit" variant="primary" busy={busy === "give"} disabled={!added.length && !gone.length}>
          {busy === "give" ? "Saving…" : "Save"}
        </BusyButton>
      </DialogFooter>
    </form>
  );
}
