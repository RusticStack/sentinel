"use client";
import { useRouter } from "next/navigation";
import { lazy, Suspense, useState } from "react";
import { get } from "@/api/browser";
import type { Credential } from "@/api/sources";
import { BusyButton } from "@/components/form/busy-button";
import { FormProblem } from "@/components/form/form-problem";
import { FormRow } from "@/components/form/form-row";
import { useChange, why } from "@/components/form/use-change";
import { type Problems, useForm } from "@/components/form/use-form";
import { toast } from "@/components/form/messages";
import { Command } from "@/components/page/disclosure";
import { ChevronRightIcon } from "@/components/ui/icons";
import { Input } from "@/components/ui/input";
import { NativeSelect } from "@/components/ui/native-select";
import { Textarea } from "@/components/ui/textarea";
import { namedRepositoryHref } from "@/lib/routes";
import type { IssuedToken } from "./hook-token";
import { everyRefOr, INTERVALS, pathProblem, REFS_PROBLEM, refsOf, remoteOf } from "./source-words";

const HookToken = lazy(() => import("./hook-token").then((module) => ({ default: module.HookToken })));

type Values = Record<string, string>;

/** A repository on any Git server. The fields follow the address: an SSH one needs a key, an HTTPS one often nothing. */
export function GitRepository({ slug, platform }: { slug: string; platform: boolean }) {
  const router = useRouter();
  const { send } = useChange();
  const [address, setAddress] = useState("");
  const [name, setName] = useState<string | null>(null);
  const [signIn, setSignIn] = useState("none");
  const [starts, setStarts] = useState("poll");
  /** The server a platform administrator has to allow first, and the request that waits for it. */
  const [unknown, setUnknown] = useState<{ destination: string; values: Values } | null>(null);
  const [allowing, setAllowing] = useState(false);
  const [issued, setIssued] = useState<{ name: string; token: IssuedToken } | null>(null);
  const remote = remoteOf(address);
  const ssh = remote?.transport === "ssh";
  const { form, problems, busy, setProblems } = useForm((values) => create(values));
  const called = name ?? remote?.name ?? "";

  async function create(values: Values): Promise<Problems | void> {
    setUnknown(null);
    const watched = refsOf(values.watched ?? "");
    const allowed = refsOf(values.refs ?? "");
    const path = (values.path ?? "").trim();
    const wrong: Problems = {
      remote: remote ? undefined : address.trim() ? "Enter an address like https://git.example.com/team/app.git or ssh://git@git.example.com/team/app.git, without a password in it." : "Enter the repository's address.",
      name: /^[A-Za-z0-9._-]{1,128}$/.test(called) ? undefined : "Use up to 128 letters, digits, dots, dashes and underscores.",
      username: !ssh && signIn === "token" && !values.username ? "Enter the user name." : undefined,
      secret: !ssh && signIn === "token" && !values.secret ? "Enter the token." : undefined,
      private_key: ssh && !values.private_key?.trim() ? "Paste the private key." : undefined,
      trust: ssh && !values.trust?.trim() ? "Paste the server's host key, so that nobody else can pass for it." : undefined,
      watched: starts === "poll" ? (watched ? (watched.length ? undefined : "Name at least one branch.") : REFS_PROBLEM) : undefined,
      refs: allowed ? undefined : REFS_PROBLEM,
      path: pathProblem(path),
    };
    if (Object.values(wrong).some(Boolean) || !remote || !watched || !allowed) return wrong;
    const credential: Credential = ssh ? { kind: "ssh", private_key: `${values.private_key!.trim()}\n` } : signIn === "token" ? { kind: "https", username: values.username!, secret: values.secret! } : { kind: "none" };
    const result = await send<{ name: string }>("create", `/api/v1/tenants/${encodeURIComponent(slug)}/repos`, {
      body: {
        name: called,
        source: {
          remote: remote.address,
          credential,
          ...(values.trust?.trim() ? { trust: `${values.trust.trim()}\n` } : null),
          allowed_refs: everyRefOr(allowed),
          pipeline_path: path,
          ...(starts === "poll" ? { polling: { interval_ms: Number(values.interval), refs: watched } } : null),
        },
      },
    });
    if (!result.ok) {
      const { status, details } = result.error;
      if (details?.reason === "destination_not_allowed" && typeof details.destination === "string") return setUnknown({ destination: details.destination, values });
      if (details?.reason === "no_master_key") return { form: "The controller has no master key to seal the repository's credential with. It makes one when it starts for the first time, so look in its log for why it could not." };
      return status === 409 ? { name: "There is a repository with this name already." } : { form: why(result.error) };
    }
    toast("done", `${called} is added.`);
    if (starts === "hook") {
      const token = await send<IssuedToken>("token", `/api/v1/tenants/${encodeURIComponent(slug)}/repos/${encodeURIComponent(called)}/source/hook-token`, {});
      if (token.ok) return setIssued({ name: called, token: token.value });
      toast("failed", `The hook has no token yet. ${why(token.error)}`);
    }
    router.push(namedRepositoryHref(slug, called, "settings"));
  }

  async function allow() {
    if (!unknown) return;
    setAllowing(true);
    setProblems({});
    const settings = await get<{ settings: { source_destinations: string[] } }>("/api/v1/admin/settings");
    const known = settings.ok ? settings.value.settings.source_destinations : [];
    const changed = settings.ok ? await send("allow", "/api/v1/admin/settings", { method: "PATCH", body: { source_destinations: [...known, unknown.destination] } }) : settings;
    const found = changed.ok ? await create(unknown.values) : { form: why(changed.error) };
    setAllowing(false);
    setProblems(found ?? {});
  }

  if (issued)
    return (
      <Suspense>
        <HookToken of={issued.token} name={issued.name} onDone={() => router.push(namedRepositoryHref(slug, issued.name, "settings"))} />
      </Suspense>
    );
  const text = { autoComplete: "off", autoCapitalize: "none", spellCheck: false } as const;
  return (
    <form {...form} aria-label="Add a repository from a Git server">
      <FormRow label="Address" hint="As you would give it to git clone." error={problems.remote}>
        {(wiring) => <Input {...wiring} {...text} name="remote" inputMode="url" placeholder="https://git.example.com/team/app.git" value={address} onChange={(event) => (setAddress(event.target.value), setUnknown(null))} className="max-w-120" />}
      </FormRow>
      <FormRow label="Name here" hint="In lists, links and the command line." error={problems.name}>
        {(wiring) => <Input {...wiring} {...text} name="name" maxLength={128} value={called} onChange={(event) => setName(event.target.value)} className="max-w-80" />}
      </FormRow>
      {ssh ? (
        <>
          <FormRow label="Deploy key" hint="The private half, without a passphrase. Reading is all it has to allow. It is sealed, and nobody can read it back." error={problems.private_key}>
            {(wiring) => <Textarea {...wiring} {...text} name="private_key" rows={4} className="max-w-120 font-mono text-xs!" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----" />}
          </FormRow>
          <FormRow label="Host key" hint="Sentinel talks only to the server that has it. Compare it with what the server's operator says." error={problems.trust}>
            {(wiring) => (
              <div className="flex w-full max-w-120 flex-col gap-2">
                <Textarea {...wiring} {...text} name="trust" rows={3} placeholder={`${remote.host} ssh-ed25519 AAAA…`} className="font-mono text-xs!" />
                <Command>{`ssh-keyscan ${remote.port ? `-p ${remote.port} ` : ""}${remote.host}`}</Command>
              </div>
            )}
          </FormRow>
        </>
      ) : (
        <>
          <FormRow label="Sign-in" hint="A token that may only read is enough.">
            {(wiring) => (
              <NativeSelect {...wiring} name="sign_in" value={signIn} onChange={(event) => setSignIn(event.target.value)} className="w-full max-w-80">
                <option value="none">None, everybody may read it</option>
                <option value="token">User name and token</option>
              </NativeSelect>
            )}
          </FormRow>
          {signIn === "token" ? (
            <>
              <FormRow label="User name" error={problems.username}>
                {(wiring) => <Input {...wiring} {...text} name="username" className="max-w-80" />}
              </FormRow>
              <FormRow label="Token or password" hint="It is sealed, and nobody can read it back." error={problems.secret}>
                {(wiring) => <Input {...wiring} type="password" name="secret" autoComplete="new-password" className="max-w-80" />}
              </FormRow>
            </>
          ) : null}
        </>
      )}
      <FormRow label="Runs start" hint={{ poll: "Nothing has to be installed on the Git server.", hook: "Runs start at once. After this you get a token for the hook on the Git server.", hand: "Nothing starts by itself. You can change this later." }[starts]}>
        {(wiring) => (
          <NativeSelect {...wiring} name="starts" value={starts} onChange={(event) => setStarts(event.target.value)} className="w-full max-w-80">
            <option value="poll">When Sentinel sees a push</option>
            <option value="hook">When the Git server reports a push</option>
            <option value="hand">Only by hand</option>
          </NativeSelect>
        )}
      </FormRow>
      {starts === "poll" ? (
        <FormRow label="Look every" hint="Name branches with commas between them, tags as tags/v*." error={problems.watched}>
          {(wiring) => (
            <>
              <NativeSelect id={wiring.id} name="interval" defaultValue="60000" className="w-32">
                {INTERVALS.map(([ms, label]) => (
                  <option key={ms} value={ms}>
                    {label}
                  </option>
                ))}
              </NativeSelect>
              <span className="text-muted-foreground">at</span>
              <Input {...text} aria-label="Branches to look at" aria-describedby={wiring["aria-describedby"]} aria-invalid={wiring["aria-invalid"]} name="watched" defaultValue="main" className="max-w-41" />
            </>
          )}
        </FormRow>
      ) : null}
      <details className="group border-t" open={problems.refs || problems.path ? true : undefined}>
        <summary className="flex min-h-10 cursor-pointer list-none items-center gap-2 px-(--gutter) font-medium transition-colors hover:bg-muted [&::-webkit-details-marker]:hidden">
          <ChevronRightIcon className="size-4 shrink-0 text-faint transition-transform group-open:rotate-90" />
          What may build, the pipeline file{ssh ? "" : ", the certificate"}
        </summary>
      <FormRow label="May build" hint="Branches and tags, with commas between them. Empty: every one." error={problems.refs}>
        {(wiring) => <Input {...wiring} {...text} name="refs" placeholder="Every branch and tag" className="max-w-80" />}
      </FormRow>
      <FormRow label="Pipeline file" error={problems.path}>
        {(wiring) => <Input {...wiring} {...text} name="path" defaultValue=".sentinel.yml" className="max-w-80 font-mono" />}
      </FormRow>
      {ssh ? null : (
        <FormRow label="Certificate authority" hint="Only for a server whose certificate is not from a public one.">
          {(wiring) => <Textarea {...wiring} {...text} name="trust" rows={2} placeholder="-----BEGIN CERTIFICATE-----" className="max-w-120 font-mono text-xs!" />}
        </FormRow>
      )}
      </details>
      <div className="flex flex-col gap-3 border-t px-(--gutter) py-3 md:pl-[calc(var(--gutter)+292px)]">
        <FormProblem>{problems.form}</FormProblem>
        <div role="status" className="empty:hidden">
          {unknown ? (
            <div ref={(box) => box?.scrollIntoView({ block: "nearest" })} className="max-w-120 scroll-mb-20 rounded-md bg-warn-tint px-3 py-2.5">
              <p className="font-medium">
                <span className="break-all">{unknown.destination}</span> is new to this deployment
              </p>
              <p className="mt-0.5 text-muted-foreground">{platform ? "Once you allow it, administrators of every organization can add repositories from it." : "A platform administrator has to allow this Git server first. Send them its address, then add the repository again. What you typed stays here."}</p>
            </div>
          ) : null}
        </div>
        {unknown && platform ? (
          <BusyButton variant="primary" busy={allowing} onClick={allow} className="self-start">
            {allowing ? "Adding…" : "Allow it and add the repository"}
          </BusyButton>
        ) : (
          <BusyButton type="submit" variant="primary" busy={busy} className="self-start">
            {busy ? "Adding…" : "Add repository"}
          </BusyButton>
        )}
      </div>
    </form>
  );
}
