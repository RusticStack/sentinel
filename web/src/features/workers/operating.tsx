import type { Host, HostView } from "@/api/administration";
import { BusyButton } from "@/components/form/busy-button";
import { useChange } from "@/components/form/use-change";
import { Section } from "@/components/page/section";
import { Command } from "./command";
import { Limits } from "./limits";
import { hasNetwork, type Machine } from "./machines";

/** What whoever operates a machine decides about it. */
export default function Operating({ of, host, onSaved }: { of: Machine; host: Host; onSaved: () => void }) {
  return (
    <>
      <Network of={of} />
      <Root id={of.id} name={of.name} host={host.host} onSaved={onSaved} />
      <Limits id={of.id} name={of.name} host={host.host} onSaved={onSaved} />
    </>
  );
}

function Root({ id, name, host: { exposed }, onSaved }: { id: string; name: string; host: HostView; onSaved: () => void }) {
  const { busy, press } = useChange();
  const change = async () => {
    const done = exposed ? `${name} keeps caches readable from now on.` : `${name} keeps nothing readable between jobs from now on.`;
    if (await press("exposed", `/api/v1/admin/workers/${id}/exposed`, { method: "PUT", body: { exposed: !exposed } }, done, "Nothing changed.")) onSaved();
  };
  return (
    <Section title="Other people can get root on this machine" aside={exposed ? "Yes" : "No"}>
      <div className="px-(--gutter) pb-4 text-muted-foreground">
        <p className="max-w-[72ch]">
          {exposed
            ? "Caches and source are encrypted there or not kept while no job of their organization runs, and private images are removed. The first job after a pause starts slower."
            : "Caches and source stay readable there between jobs, which is fastest. Say yes if anybody but you can get root. It then finishes its jobs, wipes what it keeps and takes the next one."}{" "}
          Root sees everything of a job while it runs, whatever you choose.
        </p>
        <BusyButton size="sm" className="mt-3" busy={busy === "exposed"} onClick={change}>
          {exposed ? "Change to no" : "Change to yes"}
        </BusyButton>
      </div>
    </Section>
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
