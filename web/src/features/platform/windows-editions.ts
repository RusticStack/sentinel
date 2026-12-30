export const KEY_PATH = "/api/v1/admin/windows/key";
/** What is typed before the key is stored or removed. */
export const KEY_NAME = "windows";

/** `ServerDatacenter` is Windows Server Datacenter. */
export const editionName = (edition: string) => `Windows Server ${edition.replace(/^Server/, "")}`;

/** How long an evaluation still runs. */
export function daysLeft(ends: number, now: number): string {
  const days = Math.floor((ends - now) / 86_400_000);
  if (days < 0) return "Evaluation, ended";
  return `Evaluation, ${days === 1 ? "1 day" : `${days} days`} left`;
}

/** As it is printed: five groups of five. */
export const isKey = (text: string) => /^[a-z0-9]{5}(-[a-z0-9]{5}){4}$/i.test(text.trim());
