import { ShowOnce } from "@/components/form/show-once";

export interface IssuedToken {
  token: string;
  url: string;
}

/** What the Git server's hook needs, in the form its settings file has. */
export function HookToken({ of: { token, url }, name, inside, onDone }: { of: IssuedToken; name: string; /** A dialog, which has the heading. */ inside?: boolean; onDone: () => void }) {
  return (
    <div className={inside ? "flex flex-col gap-4" : "flex max-w-160 flex-col gap-4 border-t px-(--gutter) py-5"}>
      {inside ? null : (
        <h2 tabIndex={-1} ref={(heading) => heading?.focus()} className="text-base font-medium outline-none">
          {name} is added. Now the hook on the Git server
        </h2>
      )}
      <p className="text-muted-foreground">
        Copy <code className="font-mono text-xs">examples/hooks/post-receive</code> from the Sentinel repository into the hooks of this one on the Git server. Beside it goes <code className="font-mono text-xs">sentinel-hook.env</code>, with these two lines in place of the example&apos;s. Whoever has the token can start
        runs of any commit, so keep the file private. Sentinel shows it only now.
      </p>
      <ShowOnce secrets={[`SENTINEL_INTAKE_URL=${url}`, `SENTINEL_HOOK_SECRET=${token}`]} done="I have stored it" onDone={onDone} />
    </div>
  );
}
