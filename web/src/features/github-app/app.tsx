import type { GithubApp } from "@/api/types";
import { Note } from "@/components/page/note";
import { Fact, Facts, Section } from "@/components/page/section";
import { UNREACHABLE } from "@/lib/github-app";

export const Unreachable = ({ app }: { app: GithubApp }) => (
  <Note warn>
    <strong className="font-medium text-foreground">GitHub cannot reach this controller</strong>, because {app.reason ? UNREACHABLE[app.reason] : "it cannot deliver events to it"}. Pushes and pull requests start no runs. Results still appear on commits,
    and runs can be started from the command line. To change it, make <code className="font-mono text-xs break-all text-foreground">{app.webhook_url ?? "the controller"}</code> reachable over HTTPS from the internet
    {app.app ? ", then turn the webhook on in the App's settings on GitHub" : " before you create the App"}.
  </Note>
);

export const Unusable = () => (
  <Note warn>
    <strong className="font-medium text-foreground">The controller cannot open the key of this App</strong>, so it builds nothing and reports nothing through it. A platform administrator gives it a new key on the controller&apos;s machine with{" "}
    <code className="font-mono text-xs text-foreground">sentinel admin github add</code>.
  </Note>
);

export function AppFacts({ app: { app, webhook_url } }: { app: GithubApp }) {
  if (!app) return null;
  return (
    <Section title="The App" id="app">
      <Facts className="max-w-160">
        <Fact label="Name">
          <a href={app.html_url} className="underline decoration-line-strong hover:decoration-current">
            {app.name}
          </a>
        </Fact>
        <Fact label="Owner on GitHub">{app.owner}</Fact>
        {webhook_url ? (
          <Fact label="Events go to" mono>
            <span className="break-all">{webhook_url}</span>
          </Fact>
        ) : null}
      </Facts>
    </Section>
  );
}
