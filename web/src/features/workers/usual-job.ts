import type { HostView } from "../../api/administration.ts";
import { cores } from "../../lib/amounts.ts";
import { bytes } from "../../lib/format.ts";

const MIB = 2 ** 20;
const NAMES = { cpu_millis: "cpu", memory_bytes: "memory", disk_bytes: "disk" } as const;
const and = (parts: string[]) => parts.join(", ").replace(/, ([^,]*)$/, " and $1");

/** What a job that names no resources asks for beyond what the machine offers, and what the pipeline would have to say. Null where it fits. */
export function tooSmall({ effective, usual_job: usual }: Pick<HostView, "effective" | "usual_job">): { says: string; resources: string } | null {
  const short = (Object.keys(NAMES) as (keyof typeof NAMES)[]).filter((what) => effective[what] < usual[what]);
  if (!short.length) return null;
  const sizes = (of: typeof usual) => and(short.map((what) => (what === "cpu_millis" ? cores(of[what]) : `${bytes(of[what])} of ${NAMES[what]}`)));
  const written = short.map((what) => `${NAMES[what]}: ${what === "cpu_millis" ? Math.floor(effective[what] / 10) / 100 : `${Math.floor(effective[what] / MIB)}MiB`}`);
  return { says: `Jobs that name no ${and(short.map((what) => NAMES[what]))} ask for ${sizes(usual)}. This machine offers ${sizes(effective)}.`, resources: `resources: {${written.join(", ")}}` };
}
