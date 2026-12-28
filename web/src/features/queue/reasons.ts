import { words } from "../../lib/format.ts";

const PAUSES: Record<string, string> = { disk_below_watermark: "the controller is short of disk space" };

export const pauseText = (code: string) => PAUSES[code] ?? words(code);
