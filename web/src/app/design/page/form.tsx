"use client";
import { useState } from "react";
import { FormRow } from "@/components/form/form-row";
import { SaveBar } from "@/components/form/save-bar";
import { Wizard } from "@/components/page/layouts";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";

export function ExampleForm() {
  const [changed, setChanged] = useState(false);
  return (
    <form onChange={() => setChanged(true)} onReset={() => setChanged(false)} onSubmit={(event) => event.preventDefault()}>
      <FormRow label="Quota" hint="Artifacts, uploads and logs count. Caches do not." applies="The platform allows up to 200 GiB.">
        {(wiring) => (
          <>
            <Input {...wiring} defaultValue="50" inputMode="decimal" className="w-28!" />
            <span className="text-muted-foreground">GiB</span>
          </>
        )}
      </FormRow>
      <FormRow label="Keep logs for" hint="Flaky test results are kept as long." error="Between 1 and 366 days.">
        {(wiring) => (
          <>
            <Input {...wiring} placeholder="90" inputMode="numeric" className="w-28!" />
            <span className="text-muted-foreground">days</span>
          </>
        )}
      </FormRow>
      <FormRow label="Mail administrators at 80 %" hint="One message each time the limit is crossed.">
        {(wiring) => <Switch {...wiring} defaultChecked />}
      </FormRow>
      <SaveBar action="Save limits" changed={changed} busy={false} onDiscard={() => setChanged(false)} effect="Lowering a limit also applies to what is stored already." />
    </form>
  );
}

const STEPS = ["Administrator", "Accounts", "Deployment", "Review"];

export function ExampleWizard() {
  const [at, setAt] = useState(1);
  return (
    <Wizard steps={STEPS} at={at} onBack={setAt} title="Who gets an account?" lead="You can change this later on the platform's registration page.">
      <Button variant="primary" onClick={() => setAt(Math.min(at + 1, STEPS.length - 1))}>
        Continue
      </Button>
    </Wizard>
  );
}
