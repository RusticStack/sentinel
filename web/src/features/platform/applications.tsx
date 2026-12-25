"use client";
import { lazy, Suspense, useState } from "react";
import { Button } from "@/ui/button";
import { useChange, why } from "@/ui/use-change";

const Confirm = lazy(() => import("@/ui/confirm"));

export function Decide({ user, name }: { user: string; name: string }) {
  const { busy, send, press } = useChange();
  const [rejecting, setRejecting] = useState(false);
  const path = `/api/v1/admin/registrations/${user}`;
  return (
    <>
      <Button busy={busy === "approve"} onClick={() => press("approve", `${path}/approve`, { body: {} }, `${name} can sign in now.`, `${name} is not approved.`)}>
        Approve<span className="sr-only"> {name}</span>
      </Button>
      <Button onClick={() => setRejecting(true)}>
        Reject<span className="sr-only"> {name}</span>
      </Button>
      <Suspense fallback={null}>
        {rejecting ? (
          <Confirm
            title={`Reject ${name}?`}
            action="Reject"
            keep="Decide later"
            onConfirm={async () => {
              const result = await send("reject", `${path}/reject`, { body: {} }, `${name} is rejected.`);
              return result.ok ? null : why(result.error);
            }}
            onClose={() => setRejecting(false)}
          >
            <p>This is final. The account can never be approved, not even later.</p>
          </Confirm>
        ) : null}
      </Suspense>
    </>
  );
}
