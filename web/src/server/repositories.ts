import "server-only";
import { cache } from "react";
import type { RepositorySummary } from "@/api/types";
import { read, required } from "./controller";

export const repositorySummaryPath = (id: string) => `/api/v1/repositories/${encodeURIComponent(id)}`;

/** Read once per page render: its frame, its title and its content name it. */
export const repositoryOf = cache(async (id: string) => required(await read<RepositorySummary>(repositorySummaryPath(id))));
