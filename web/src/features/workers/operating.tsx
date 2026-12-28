import type { Host } from "@/api/administration";
import { Section } from "@/components/page/section";
import { Command } from "./command";
import { Limits } from "./limits";
import { hasNetwork, type Machine } from "./machines";

/** What whoever operates a machine decides about it. */
export default function Operating({ of, host, onSaved }: { of: Machine; host: Host; onSaved: () => void }) {
  return (
    <>
      <Network of={of} />
      <Limits id={of.id} name={of.name} host={host.host} onSaved={onSaved} />
    </>
  );
}

/** Set on the machine and nowhere else: its operator decides what the code of others may reach from there. */
function Network({ of }: { of: Machine }) {
  const has = hasNetwork(of);
  if (has === null) return null;
  return (
    <Section title="Network for jobs" aside={has ? "Allowed" : "Not allowed"}>
      <div className="px-(--gutter) pb-4 text-muted-foreground">
        <p className="max-w-[72ch]">{has ? "Its jobs may use the network, and it takes jobs that ask for the label egress. That is for code you trust." : "Its jobs only see what is in the repository and the image. Jobs that ask for the label egress wait for another worker."}</p>
        <div className="mt-2">
          To {has ? "take it away" : "allow it"}, run this on the machine:
          <Command text={has ? "sudo sentinel-worker job-network none" : "sudo sentinel-worker job-network egress --with-packages"} />
        </div>
      </div>
    </Section>
  );
}
