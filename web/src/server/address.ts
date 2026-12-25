import { isIP } from "node:net";

/**
 * The address of the browser, for the controller's per-client limits. Only the header the operator named is read, and
 * of it only the last entry: that is the one the operator's own proxy wrote, everything before it is the client's word.
 */
export function clientAddress(headers: Headers, name = process.env.SENTINEL_CLIENT_IP_HEADER): string | null {
  if (!name) return null;
  const last = headers.get(name)?.split(",").at(-1)?.trim() ?? "";
  const address = last.replace(/^\[(.*)\]$/, "$1");
  return isIP(address) ? address : null;
}
