const PERMISSIONS: Record<string, string> = {
  actions: "Actions (read)",
  administration: "Administration (read and write)",
  contents: "Contents (read and write)",
  organization_self_hosted_runners: "Self-hosted runners of the organization (read and write)",
  pull_requests: "Pull requests (read and write)",
  workflows: "Workflows (read and write)",
};
export const permissions = (missing: string[]) => missing.map((name) => PERMISSIONS[name] ?? name).join(", ");

/** "4 cores, 8 GiB, Ubuntu 24.04 on ARM", as the label says it. */
export function sizeOf(label: string): string | null {
  const [, cores, year, month, arm] = /^sentinel-(\d+)vcpu-ubuntu-(\d\d)(\d\d)(-arm)?$/.exec(label) ?? [];
  return cores ? `${cores} cores, ${Number(cores) * 2} GiB, Ubuntu ${year}.${month}${arm ? " on ARM" : ""}` : null;
}

/** Why a job stays where it is, for somebody who did not write the analyzer. */
const STAYS: Record<string, string> = {
  macos: "Needs a Mac, and there is none here",
  gpu: "Needs a GPU, and there is none here",
  no_class: "No label here fits the one it names",
  not_served: "The label it would need is not offered",
  docker: "Needs Docker, which takes a worker with microVMs",
  expression: "Its label is computed",
  matrix: "Its matrix uses different runners",
  reusable: "Calls another workflow, whose jobs name their own",
  written: "Its label is written in a way Sentinel does not edit",
};
export const staysBecause = ({ reason, note }: { reason: string; note: string }) => STAYS[reason] ?? note;
