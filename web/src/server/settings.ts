import "server-only";
import { cache } from "react";
import type { Settings } from "@/api/administration";
import { read, required } from "./controller";

/** The deployment's settings, for its administrators. */
export const settingsOf = cache(async () => required(await read<Settings>("/api/v1/admin/settings")));
