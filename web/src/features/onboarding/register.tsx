"use client";
import { useState } from "react";
import { PhaseTitle } from "@/ui/phase-title";
import { CheckEmail } from "./check-email";
import { type SignedUp, SignUp } from "./sign-up";

export function Register() {
  const [done, setDone] = useState<SignedUp | null>(null);
  return (
    <>
      <PhaseTitle>{done ? "Confirm your address" : "Create an account"}</PhaseTitle>
      {done ? (
        <CheckEmail {...done} />
      ) : (
        <div className="mt-6">
          <SignUp onDone={setDone} />
        </div>
      )}
    </>
  );
}
