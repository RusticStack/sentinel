"use client";
import { type ReactNode, useEffect, useState } from "react";
import { explain, postPublic } from "@/api/browser";
import type { SetupDone } from "@/api/types";
import { BusyButton } from "@/components/form/busy-button";
import { Choices } from "@/components/form/choices";
import { Field } from "@/components/form/field";
import { FormProblem } from "@/components/form/form-problem";
import { ForAccount, NewPassword } from "@/components/form/password";
import { type Problems, useForm } from "@/components/form/use-form";
import { Phase } from "@/components/page/phase";
import { Note } from "@/components/page/signed-out";
import { Wizard } from "@/components/page/wizard";
import { Button, buttonVariants } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Link } from "@/components/ui/link";
import { Enroll } from "@/features/account/enroll";
import { emailProblem, originProblem, slugProblem } from "@/lib/fields";
import { tooMany } from "@/lib/format";
import { isSetupToken } from "@/lib/one-time";
import { passwordProblem } from "@/lib/password";
import { type Answers, EMPTY, loadDraft, saveDraft } from "./draft";
import { MailStep } from "./mail";
import { WhatNext } from "./what-next";

const STEPS = ["Token", "Administrator", "Accounts", "Deployment", "Email", "Review"];
const [TOKEN, ADMINISTRATOR, ACCOUNTS, DEPLOYMENT, EMAIL, REVIEW] = [0, 1, 2, 3, 4, 5];

const REGISTRATION = [
  { value: "invite-only", label: "People you invite", hint: "By email, or by a link that you pass on. Recommended." },
  { value: "approval-required", label: "Anyone, after your approval", hint: "Everyone who can open this address can ask for an account. It waits until you approve it." },
  { value: "closed", label: "Nobody", hint: "Not even with an invitation. You can open it later." },
];
const CREATION = [
  { value: "super-admin-only", label: "Platform administrators", hint: "You create them and add people." },
  { value: "approved-users", label: "Everyone with an account", hint: "Each person can create up to 10 and administers those." },
];

const WORDS: { title: string; lead: ReactNode }[] = [
  {
    title: "Show that this server is yours",
    lead: (
      <>
        The controller wrote a token when it started: to the file <Code>setup-token</Code> in its data directory, and once to its log, in the line <Code>setup_required</Code>.
      </>
    ),
  },
  { title: "Create the administrator", lead: "This account administers the whole deployment. Its address counts as confirmed." },
  { title: "Who may come in?", lead: "Everyone sees only the organizations they belong to, whatever you choose. You can change both later." },
  { title: "The deployment and its first organization", lead: "Repositories and their runs belong to an organization, so most people create the first one here." },
  { title: "Send email", lead: "For invitations and confirmation links, through Resend. You can go on without: you then hand the links over yourself." },
  { title: "Check your answers", lead: "Nothing exists yet. All of this is created at once." },
];

/** Panel content that is not a step. */
const Inside = ({ children }: { children: ReactNode }) => <div className="px-(--gutter) pt-5 pb-6">{children}</div>;

export function SetupWizard({ mail }: { mail: boolean }) {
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
      <Inside>
        <Phase title="Sentinel is set up already" lead="Somebody created the administrator before you finished, in another browser or on the controller's machine. Nothing you entered here was saved.">
          <Link href="/login" className={buttonVariants({ variant: "primary", size: "lg", className: "self-start" })}>
            Go to sign-in
          </Link>
        </Phase>
      </Inside>
    );
  }
  if (done?.phase === "secure") {
    const finish = () => {
      setPassword("");
      setDone({ ...done, phase: "next" });
    };
    return (
      <>
        <Note>Sentinel is set up and you are signed in.</Note>
        <Inside>
          <Phase
            title="Protect your account"
            lead="Your account can change everything here. An authenticator app adds a code that is asked for before changes that matter, so a stolen password is not enough to make them."
          >
            <Enroll
              account={answers.email}
              password
              typed={password}
              onDone={finish}
              other={
                <Button size="lg" onClick={finish}>
                  Not now
                </Button>
              }
            />
          </Phase>
        </Inside>
      </>
    );
  }
  if (done) {
    return (
      <Inside>
        <WhatNext organization={done.organization} />
      </Inside>
    );
  }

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


  /** To a step that was finished, and from there straight back to this one. */
  const change = (to: number) => {
    const form = document.querySelector<HTMLFormElement>("#setup-step");
    setGoal(Math.max(goal, step));
    go(to, form ? { ...answers, ...answersIn(Object.fromEntries(new FormData(form)) as Record<string, string>) } : answers);
  };

  return (
    <>
      {resumed && step === TOKEN && !refused.token ? <Note>Your answers are still here. Only the token and the password are not kept, so enter those again.</Note> : null}
      <Wizard steps={STEPS} at={step} onBack={change} title={WORDS[step]!.title} lead={WORDS[step]!.lead}>
        {step === EMAIL ? <MailStep configured={mail} token={token} to={answers.email} onTokenRefused={tokenRefused} onClosed={() => setClosed(true)} /> : null}
        <Step
          key={step}
          refused={refused}
          onForward={forward}
          action={step === REVIEW ? "Create all of this" : goal === REVIEW && step !== TOKEN ? "Back to the review" : "Next"}
          onBack={step === TOKEN ? null : (values) => go(step - 1, { ...answers, ...answersIn(values) })}
        >
          {(problems) => (
            <>
              {step === TOKEN ? (
                <>
                  <ForAccount name="" />
                  <Text name="token" label="Setup token" hint="It works for one hour. Restarting the controller makes a new one." code initial="" problem={problems.token} />
                </>
              ) : null}
              {step === ADMINISTRATOR ? (
                <>
                  <Text name="email" label="Email address" type="email" autoComplete="email" initial={answers.email} problem={problems.email} />
                  <Text name="display_name" label="Your name" hint="Optional. Others in your organizations see it." autoComplete="name" maxLength={128} initial={answers.display_name} />
                  <NewPassword label="Password" name="password" error={problems.password} defaultValue={password} context={[answers.email, answers.display_name]} />
                </>
              ) : null}
              {step === ACCOUNTS ? (
                <>
                  <Choices name="registration" legend="Who can get an account?" options={REGISTRATION} chosen={answers.registration} />
                  <Choices name="tenant_creation" legend="Who can create organizations?" options={CREATION} chosen={answers.tenant_creation} />
                </>
              ) : null}
              {step === DEPLOYMENT ? (
                <>
                  <Text name="organization" label="First organization" hint="Optional. Lowercase letters, digits and hyphens, such as acme." code initial={answers.organization} problem={problems.organization} />
                  <Text name="instance_name" label="Name of this deployment" hint="Shown to people who are invited, and part of the GitHub App's name." maxLength={64} initial={answers.instance_name} problem={problems.instance_name} />
                  <Text name="base_url" label="Address people open" type="url" hint="Keep it the same as public_url in server.toml, which links in emails and GitHub use." initial={answers.base_url} problem={problems.base_url} />
                  <Text name="personal_namespace" label="Your personal namespace" hint="Optional. Like an organization, for repositories of your own." code initial={answers.personal_namespace} problem={problems.personal_namespace} />
                </>
              ) : null}
              {step === REVIEW ? <Review answers={answers} onChange={change} /> : null}
            </>
          )}
        </Step>
      </Wizard>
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
  onForward,
  onBack,
  children,
}: {
  refused: Problems;
  action: string;
  onForward: (values: Record<string, string>) => Promise<Problems | void>;
  onBack: ((values: Record<string, string>) => void) | null;
  children: (problems: Problems) => ReactNode;
}) {
  const { form, busy, problems, setProblems } = useForm(onForward);
  useEffect(() => setProblems(refused), [refused, setProblems]);
  return (
    <form id="setup-step" {...form} className="flex flex-col gap-5">
      {children(problems)}
      <FormProblem>{problems.form}</FormProblem>
      <div className="mt-1 flex flex-row-reverse justify-between gap-2">
        {/* First in the document, so that Enter in a field presses it. */}
        <BusyButton type="submit" variant="primary" size="lg" busy={busy}>
          {busy ? "Working…" : action}
        </BusyButton>
        {onBack ? (
          <Button size="lg" onClick={() => onBack(Object.fromEntries(new FormData(form.ref.current!)) as Record<string, string>)}>
            Back
          </Button>
        ) : null}
      </div>
    </form>
  );
}

interface TextProps {
  name: string;
  label: string;
  hint?: string;
  problem?: ReactNode;
  initial: string;
  code?: boolean;
  type?: string;
  autoComplete?: string;
  maxLength?: number;
}

const Text = ({ name, label, hint, problem, initial, code, ...rest }: TextProps) => (
  <Field label={label} hint={hint} error={problem}>
    {(wiring) => (
      <Input
        large
        autoComplete="off"
        {...wiring}
        {...rest}
        name={name}
        defaultValue={initial}
        autoCapitalize={name === "display_name" || name === "instance_name" ? undefined : "none"}
        spellCheck={false}
        className={code ? "font-mono" : ""}
      />
    )}
  </Field>
);

function Code({ children }: { children: string }) {
  return <code className="font-mono text-xs text-foreground">{children}</code>;
}

function Review({ answers, onChange }: { answers: Answers; onChange: (step: number) => void }) {
  const groups: [step: number, rows: [label: string, value: string][]][] = [
    [ADMINISTRATOR!, [["Administrator", answers.display_name.trim() ? `${answers.display_name.trim()}, ${answers.email}` : answers.email]]],
    [
      ACCOUNTS!,
      [
        ["Accounts for", REGISTRATION.find(({ value }) => value === answers.registration)!.label],
        ["Organizations by", CREATION.find(({ value }) => value === answers.tenant_creation)!.label],
      ],
    ],
    [
      DEPLOYMENT!,
      [
        ["First organization", answers.organization || "None"],
        ["Name", answers.instance_name],
        ["Address", answers.base_url || "Not set"],
        ["Personal namespace", answers.personal_namespace || "None"],
      ],
    ],
  ];
  return (
    <div className="border-t">
      {groups.map(([step, rows]) => (
        <div key={step} className="flex items-start justify-between gap-4 border-b py-2.5">
          <dl className="grid min-w-0 flex-1 gap-x-4 gap-y-1.5 sm:grid-cols-[10rem_minmax(0,1fr)]">
            {rows.map(([label, value]) => (
              <div key={label} className="contents">
                <dt className="text-muted-foreground max-sm:not-first:mt-1.5">{label}</dt>
                <dd className="min-w-0 wrap-anywhere max-sm:-mt-1.5">{value}</dd>
              </div>
            ))}
          </dl>
          <button type="button" className="min-h-5 shrink-0 text-muted-foreground underline decoration-line-strong transition-colors hover:text-foreground hover:decoration-current pointer-coarse:min-h-8" onClick={() => onChange(step)}>
            Change<span className="sr-only"> {STEPS[step]!.toLowerCase()}</span>
          </button>
        </div>
      ))}
    </div>
  );
}
