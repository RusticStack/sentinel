"use client";
import { type ReactNode, useEffect, useState } from "react";
import { explain, postPublic } from "@/api/browser";
import type { SetupDone } from "@/api/types";
import { Enroll } from "@/features/account/enroll";
import { emailProblem, originProblem, slugProblem } from "@/lib/fields";
import { tooMany } from "@/lib/format";
import { isSetupToken } from "@/lib/one-time";
import { passwordProblem } from "@/lib/password";
import { Button, buttonLook } from "@/ui/button";
import { Callout } from "@/ui/callout";
import { Choices } from "@/ui/choices";
import { Field } from "@/ui/field";
import { ForAccount, FormProblem, NewPassword, type Problems, useForm } from "@/ui/form";
import { Link } from "@/ui/link";
import { PhaseTitle } from "@/ui/phase-title";
import { type Answers, EMPTY, loadDraft, saveDraft } from "./draft";
import { MailStep } from "./mail";

const STEPS = ["Setup token", "Administrator", "Accounts", "This deployment", "Email", "Review"];
const [TOKEN, ADMINISTRATOR, ACCOUNTS, DEPLOYMENT, EMAIL, REVIEW] = [0, 1, 2, 3, 4, 5];

const REGISTRATION: { value: Answers["registration"]; label: string; description: string }[] = [
  { value: "invite-only", label: "People you invite", description: "Administrators invite by email. Recommended." },
  { value: "approval-required", label: "Anyone, after your approval", description: "Everyone who can open this address can ask for an account. It waits until you approve it." },
  { value: "closed", label: "Nobody", description: "No new accounts, not even with an invitation. You can open it later." },
];
const CREATION: { value: Answers["tenant_creation"]; label: string; description: string }[] = [
  { value: "super-admin-only", label: "Platform administrators", description: "You create them and add people." },
  { value: "approved-users", label: "Everyone with an account", description: "Each person can create up to 10 and administers those." },
];

export function Wizard({ mail }: { mail: boolean }) {
  const [step, setStep] = useState(TOKEN!);
  /** Where "Next" leads when the steps between are done already: after a reload, or a change from the review. */
  const [goal, setGoal] = useState(0);
  const [answers, setAnswers] = useState(EMPTY);
  const [token, setToken] = useState("");
  const [password, setPassword] = useState("");
  const [resumed, setResumed] = useState(false);
  const [closed, setClosed] = useState(false);
  const [done, setDone] = useState<{ phase: "secure" | "next"; organization: string | null } | null>(null);
  /** A problem the controller found that belongs to an earlier step. */
  const [refused, setRefused] = useState<Problems>({});

  useEffect(() => {
    const draft = loadDraft(REVIEW!);
    setAnswers({ ...draft.answers, base_url: draft.answers.base_url || location.origin });
    setGoal(draft.step);
    setResumed(draft.step > 0);
  }, []);

  if (closed) {
    return (
      <>
        <PhaseTitle>Sentinel is set up already</PhaseTitle>
        <div className="mt-3 space-y-5">
          <p>Somebody created the administrator before you finished, in another browser or on the host. Nothing you entered here was saved.</p>
          <Link href="/login" className={buttonLook("primary")}>
            Go to sign-in
          </Link>
        </div>
      </>
    );
  }
  if (done?.phase === "secure") {
    const finish = () => {
      setPassword("");
      setDone({ ...done, phase: "next" });
    };
    return (
      <>
        <PhaseTitle>Protect your account</PhaseTitle>
        <div className="mt-3 max-w-xl space-y-5">
          <Callout tone="pass">
            <p>Sentinel is set up and you are signed in.</p>
          </Callout>
          <p>
            Your account can change everything here. An authenticator app adds a code that is asked for before changes that matter, so that a stolen
            password or session is not enough to make them.
          </p>
          <Enroll account={answers.email} password typed={password} onDone={finish} other={<Button onClick={finish}>Not now</Button>} />
        </div>
      </>
    );
  }
  if (done) return <WhatNext organization={done.organization} />;

  function go(to: number, next: Answers) {
    setAnswers(next);
    setRefused({});
    setStep(to);
    saveDraft({ answers: next, step: Math.max(to, goal) });
  }

  async function forward(values: Record<string, string>): Promise<Problems | void> {
    const { token: given, password: chosen, ...rest } = values;
    const next = { ...answers, ...rest } as Answers;
    const problems = check(step, next, given ?? token, chosen ?? password);
    if (Object.values(problems).some(Boolean)) return problems;
    if (given !== undefined) setToken(given.trim());
    if (chosen !== undefined) setPassword(chosen);
    if (step === REVIEW) return finish();
    // The password is never stored, so after a reload its step comes before the one that was reached.
    const to = goal > step + 1 && !(step === TOKEN && !password) ? goal : step + 1;
    if (to >= goal) setGoal(0);
    go(to, next);
  }

  async function finish(): Promise<Problems | void> {
    const optional = (name: keyof Answers) => (answers[name].trim() ? { [name]: answers[name].trim() } : null);
    const result = await postPublic<SetupDone>("/api/v1/setup", {
      token,
      password,
      email: answers.email.trim(),
      registration: answers.registration,
      tenant_creation: answers.tenant_creation,
      instance_name: answers.instance_name.trim(),
      ...optional("display_name"),
      ...(answers.base_url.trim() ? { base_url: answers.base_url.trim().replace(/\/+$/, "") } : null),
      ...optional("organization"),
      ...optional("personal_namespace"),
    });
    if (result.ok) {
      saveDraft(null);
      setToken("");
      return setDone({ phase: "secure", organization: result.value.organization });
    }
    const { error } = result;
    if (error.status === 404) {
      saveDraft(null);
      return setClosed(true);
    }
    if (error.details?.reason === "setup_token") return tokenRefused();
    if (error.status === 429) return { form: tooMany(error) };
    if (error.status === 409) return { form: "One of the names is taken: the administrator's address, the organization or the personal namespace. Change it, then finish again." };
    return { form: error.code === "invalid_request" ? `The controller does not accept one of the answers: ${error.message}. Change it, then finish again.` : explain(error) };
  }

  function tokenRefused() {
    setToken("");
    setGoal(step);
    setStep(TOKEN!);
    setRefused({
      token: "The controller did not accept this token. It may be mistyped or more than an hour old, or the controller was restarted since. After five wrong tries it accepts none for five minutes.",
    });
  }

  const change = (to: number) => {
    setGoal(REVIEW!);
    go(to, answers);
  };

  return (
    <>
      <p className="mt-6 text-small text-quiet">
        Step {step + 1} of {STEPS.length}
      </p>
      <PhaseTitle className="">{STEPS[step]!}</PhaseTitle>
      <div aria-hidden="true" className="mt-3 grid grid-cols-6 gap-1">
        {STEPS.map((name, i) => (
          <span key={name} className={`h-1 rounded-control ${i <= step ? "bg-ink" : "bg-raised"}`} />
        ))}
      </div>
      <Step
        key={step}
        refused={refused}
        onForward={forward}
        action={step === REVIEW ? "Finish setup" : goal === REVIEW && step !== TOKEN ? "Back to the review" : "Next"}
        before={step === EMAIL ? <MailStep configured={mail} token={token} to={answers.email} onTokenRefused={tokenRefused} onClosed={() => setClosed(true)} /> : null}
        onBack={step === TOKEN ? null : (values) => go(step - 1, { ...answers, ...answersIn(values) })}
      >
        {(problems) => (
          <>
            {step === TOKEN ? <TokenStep resumed={resumed} problem={problems.token} /> : null}
            {step === ADMINISTRATOR ? (
              <>
                <p>This account administers the whole deployment. Its address counts as confirmed.</p>
                <Text name="email" label="Email address" type="email" autoComplete="email" initial={answers.email} problem={problems.email} />
                <Text name="display_name" label="Your name" hint="Optional" autoComplete="name" maxLength={128} initial={answers.display_name} />
                <NewPassword label="Password" name="password" error={problems.password} defaultValue={password} context={[answers.email, answers.display_name]} />
              </>
            ) : null}
            {step === ACCOUNTS ? (
              <>
                <Choices name="registration" legend="Who can get an account?" options={REGISTRATION} value={answers.registration} onChange={(registration) => setAnswers({ ...answers, registration })} />
                <Choices name="tenant_creation" legend="Who can create organizations?" options={CREATION} value={answers.tenant_creation} onChange={(tenant_creation) => setAnswers({ ...answers, tenant_creation })} />
                <p className="text-small text-quiet">Everyone sees only the organizations they belong to, whatever you choose. You can change both later.</p>
              </>
            ) : null}
            {step === DEPLOYMENT ? (
              <>
                <Text name="instance_name" label="Name" hint="Shown to people who are invited, and part of the GitHub App's name." maxLength={64} initial={answers.instance_name} problem={problems.instance_name} />
                <Text name="base_url" label="Address people open" type="url" hint="Keep it the same as public_url in the controller's configuration, which links in emails and GitHub use." initial={answers.base_url} problem={problems.base_url} />
                <Text name="organization" label="First organization" hint="Optional. Lowercase letters, digits and hyphens. Repositories and their runs belong to an organization." code initial={answers.organization} problem={problems.organization} />
                <Text name="personal_namespace" label="Your personal namespace" hint="Optional. The same, for repositories of your own." code initial={answers.personal_namespace} problem={problems.personal_namespace} />
              </>
            ) : null}
            {step === REVIEW ? <Review answers={answers} onChange={change} /> : null}
          </>
        )}
      </Step>
    </>
  );
}

function answersIn(values: Record<string, string>): Partial<Answers> {
  return Object.fromEntries(Object.entries(values).filter(([name]) => name in EMPTY));
}

function check(step: number, answers: Answers, token: string, password: string): Problems {
  if (step === TOKEN) return { token: isSetupToken(token) ? null : "The token is 64 characters long, digits and the letters a to f. Copy all of it." };
  if (step === ADMINISTRATOR) return { email: emailProblem(answers.email), password: passwordProblem(password) };
  if (step !== DEPLOYMENT) return {};
  const { instance_name, base_url, organization, personal_namespace } = answers;
  return {
    instance_name: instance_name.trim() ? null : "Enter a name.",
    base_url: base_url.trim() ? originProblem(base_url) : null,
    organization: organization ? slugProblem(organization) : null,
    personal_namespace: !personal_namespace ? null : (slugProblem(personal_namespace) ?? (personal_namespace === organization ? "Choose another name than the organization's." : null)),
  };
}

function Step({
  refused,
  action,
  before,
  onForward,
  onBack,
  children,
}: {
  refused: Problems;
  action: string;
  /** What stands before the form because it is a form of its own. */
  before: ReactNode;
  onForward: (values: Record<string, string>) => Promise<Problems | void>;
  onBack: ((values: Record<string, string>) => void) | null;
  children: (problems: Problems) => ReactNode;
}) {
  const { form, busy, problems, setProblems } = useForm(onForward);
  useEffect(() => setProblems(refused), [refused, setProblems]);
  return (
    <div className="mt-6 max-w-xl space-y-5">
      {before}
      <form {...form} className="space-y-5">
        {children(problems)}
        <FormProblem>{problems.form}</FormProblem>
        <div className="flex flex-wrap gap-3">
          {onBack ? <Button onClick={() => onBack(Object.fromEntries(new FormData(form.ref.current!)) as Record<string, string>)}>Back</Button> : null}
          <Button type="submit" look="primary" busy={busy}>
            {busy ? "Working…" : action}
          </Button>
        </div>
      </form>
    </div>
  );
}

function Text({
  name,
  label,
  hint,
  problem,
  initial,
  code = false,
  ...rest
}: {
  name: string;
  label: string;
  hint?: string;
  problem?: ReactNode;
  initial: string;
  code?: boolean;
  type?: string;
  autoComplete?: string;
  maxLength?: number;
}) {
  return (
    <Field label={label} hint={hint} error={problem}>
      {(wiring) => (
        <input
          autoComplete="off"
          {...wiring}
          {...rest}
          name={name}
          defaultValue={initial}
          autoCapitalize={name === "display_name" || name === "instance_name" ? undefined : "none"}
          spellCheck={false}
          className={`field ${code ? "font-mono" : ""}`}
        />
      )}
    </Field>
  );
}

function TokenStep({ resumed, problem }: { resumed: boolean; problem: ReactNode }) {
  return (
    <>
      {resumed && !problem ? (
        <Callout>
          <p>Your answers are still here. Only the setup token and the password are not kept, so enter those again.</p>
        </Callout>
      ) : null}
      <p>
        The token shows that you run this server. The controller writes it when it starts without an administrator: to the file{" "}
        <code className="font-mono text-small">setup-token</code> in its data directory, and once to its log, in the line{" "}
        <code className="font-mono text-small">setup_required</code>.
      </p>
      <ForAccount name="" />
      <Field label="Setup token" error={problem} hint="It works for one hour. Restarting the controller makes a new one.">
        {(wiring) => <input {...wiring} name="token" autoComplete="off" autoCapitalize="none" spellCheck={false} className="field font-mono" />}
      </Field>
    </>
  );
}

function Review({ answers, onChange }: { answers: Answers; onChange: (step: number) => void }) {
  const rows: [step: number, label: string, value: string][] = [
    [ADMINISTRATOR!, "Administrator", answers.display_name.trim() ? `${answers.display_name.trim()}, ${answers.email}` : answers.email],
    [ACCOUNTS!, "Accounts for", REGISTRATION.find(({ value }) => value === answers.registration)!.label],
    [ACCOUNTS!, "Organizations created by", CREATION.find(({ value }) => value === answers.tenant_creation)!.label],
    [DEPLOYMENT!, "Name", answers.instance_name],
    [DEPLOYMENT!, "Address", answers.base_url || "Not set"],
    [DEPLOYMENT!, "First organization", answers.organization || "None"],
    [DEPLOYMENT!, "Personal namespace", answers.personal_namespace || "None"],
  ];
  return (
    <>
      <p>Nothing exists yet. When you finish, all of this is created at once.</p>
      <dl className="border-t border-edge">
        {rows.map(([step, label, value]) => (
          <div key={label} className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-4 border-b border-line py-2 sm:grid-cols-[12rem_minmax(0,1fr)_auto]">
            <dt className="text-small text-quiet max-sm:col-span-2">{label}</dt>
            <dd className="min-w-0 break-words">{value}</dd>
            <dd>
              <button type="button" className="min-h-6 text-small underline" onClick={() => onChange(step)}>
                Change<span className="sr-only"> {label.toLowerCase()}</span>
              </button>
            </dd>
          </div>
        ))}
      </dl>
    </>
  );
}

function WhatNext({ organization }: { organization: string | null }) {
  return (
    <>
      <PhaseTitle>Sentinel is ready</PhaseTitle>
      <div className="mt-3 max-w-xl space-y-5">
        <ol className="list-decimal space-y-3 pl-5">
          <li>
            <strong>Connect GitHub.</strong> Create the GitHub App, then install it on {organization ? <>the GitHub organization that belongs to {organization}</> : "a GitHub organization"}. Pushes and
            pull requests can then start runs.
          </li>
          <li>
            <strong>Connect a worker.</strong> Workers do the jobs. Until one is connected, runs wait in the queue. Stop the controller, then create a pool and a
            worker's enrollment on its host with <code className="font-mono text-small">sentinel admin pool create</code> and{" "}
            <code className="font-mono text-small">sentinel admin worker enroll</code>.
          </li>
          <li>
            <strong>Add a pipeline.</strong> Commit a <code className="font-mono text-small">.sentinel.yml</code> to a repository.
          </li>
        </ol>
        <div className="flex flex-wrap gap-3">
          <Link href="/setup/github" className={buttonLook("primary")}>
            Set up the GitHub App
          </Link>
          <Link href="/" className={buttonLook()}>
            Go to runs
          </Link>
        </div>
      </div>
    </>
  );
}
