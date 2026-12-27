"use client";
import { useState } from "react";
import { Phase } from "@/components/page/phase";
import { CheckEmail } from "./check-email";
import { type SignedUp, SignUp } from "./sign-up";

export function Register() {
  const [done, setDone] = useState<SignedUp | null>(null);
  return <Phase title={done ? "Confirm your address" : "Create an account"}>{done ? <CheckEmail {...done} /> : <SignUp onDone={setDone} />}</Phase>;
}
