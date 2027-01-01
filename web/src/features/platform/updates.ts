import type { WorkerUpdate } from "@/api/administration.ts";

/** Nothing will update it unless somebody does. */
export const byHand = ({ state }: WorkerUpdate, follow: boolean) => state === "by_hand" || (!follow && state !== "current" && state !== "unknown");

/** How far a worker is. `follow`: the controller has a signed release to give to it. */
export function wordsOf(worker: WorkerUpdate, follow: boolean): string {
  const { state, detail, connected } = worker;
  const why = detail ? `: ${detail}` : "";
  if (byHand(worker, follow)) return "Is upgraded by hand";
  switch (state) {
    case "current":
      return "Up to date";
    case "waits":
      return connected ? "Waits for its turn" : "Offline, follows when it is back";
    case "drains":
      return "Finishes its jobs first";
    case "updates":
      return "Installs the new version";
    case "failed":
      return `The update failed${why}`;
    case "later":
      return `Is tried again later${why}`;
    default:
      return "Its version is not known until it connects";
  }
}
