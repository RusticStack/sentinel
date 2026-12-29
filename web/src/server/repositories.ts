import "server-only";
import { cache } from "react";
import type { Source } from "@/api/sources";
import type { RepositorySummary } from "@/api/types";
import { read, required } from "./controller";
import { repositoryPath } from "./organizations";

export const repositorySummaryPath = (id: string) => `/api/v1/repositories/${encodeURIComponent(id)}`;

/** Read once per page render: its frame, its title and its content name it. */
export const repositoryOf = cache(async (id: string) => required(await read<RepositorySummary>(repositorySummaryPath(id))));

/** Where its code comes from. Read once per page render: its head names it too. */
export const sourceOf = cache(async (slug: string, name: string) => required(await read<Source>(`${repositoryPath(slug, name)}/source`)));
