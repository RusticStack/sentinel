import Final from "@/components/form/final";
import { useChange } from "@/components/form/use-change";
import { count } from "@/lib/format";
import type { Machine } from "./machines";

export default function Removal({ of: { id, name, work }, onRemoved, onClose }: { of: Pick<Machine, "id" | "name" | "work">; onRemoved: () => void; onClose: () => void }) {
  const { send } = useChange();
  const jobs = work?.held_attempts;
  return (
    <Final
      title={`Remove ${name}?`}
      action="Remove worker"
      name={name}
      last="Its identity is revoked for good once its jobs are done. To come back, the machine has to be added again."
      onConfirm={async (proof) => {
        const result = await send("remove", `/api/v1/admin/workers/${id}/uninstall`, { body: { proof } }, `${name} is being removed.`);
        if (result.ok) onRemoved();
        return result.ok ? null : result.error;
      }}
      onClose={onClose}
    >
      <p>
        It gets no new jobs from now on. {jobs ? `The ${count(jobs, "job")} it has ${jobs === 1 ? "is" : "are"} finished first.` : "Jobs it still has are finished first."} Then its identity is revoked for good: to come back, it has to be added again.
      </p>
      <p>
        Its files stay on the machine until you run there: <code className="font-mono text-xs">sudo sentinel-worker uninstall</code>
      </p>
    </Final>
  );
}
