import type { RunInput, Startable, StartablePipeline } from "@/api/types.ts";

export const startPath = (slug: string, name: string) => `/api/v1/tenants/${encodeURIComponent(slug)}/repos/${encodeURIComponent(name)}`;

export const startable = ({ manual, secrets }: StartablePipeline) => manual && !secrets;
export const pipelineName = ({ name }: Pick<StartablePipeline, "name">) => name ?? "Main pipeline";

/** What a control holds when nobody has touched it. A choice without a default holds nothing, so that nobody deploys by not looking. */
export const initialOf = (input: RunInput): string => (input.default === null ? (input.type === "boolean" ? "false" : "") : String(input.default));

/** What it may be, under its description. */
export function boundOf(input: RunInput): string | null {
  if (input.type === "integer") return `From ${input.min} to ${input.max}.`;
  if (input.type === "string" && input.min_length > 1) return `At least ${input.min_length} characters.`;
  return null;
}

/** The value as the controller takes it, or what is wrong with it. The controller judges all of it again. */
export function valueOf(input: RunInput, text: string): { value: string | number | boolean } | { problem: string } {
  if (input.type === "boolean") return { value: text === "true" };
  if (input.type === "choice") return text ? { value: text } : { problem: "Choose one." };
  if (input.type === "integer") {
    const number = Number(text);
    return text.trim() && Number.isSafeInteger(number) && number >= input.min && number <= input.max ? { value: number } : { problem: `Give a whole number from ${input.min} to ${input.max}.` };
  }
  if (!text && input.default === null) return { problem: "This is needed." };
  return { value: text };
}

/** Which control a refusal is about: "inputs.target: 1 to 40 bytes". */
export function refusedInput(message: string, inputs: RunInput[]): Record<string, string> {
  const [, name, why] = /^inputs\.([a-z0-9_]+): (.+)$/s.exec(message) ?? [];
  return name && why && inputs.some((input) => input.name === name) ? { [`input-${name}`]: why === "required" ? "This is needed." : `It must be ${why}.` } : { form: message };
}

/** Why nothing can be started at a branch, and what to write there. Null when something can. */
export function nothingToStart({ state, path, branch, pipelines, error }: Startable): string | null {
  if (state === "empty") return "The repository has no commit yet.";
  if (state === "missing") return `${branch} has no ${path}. A pipeline is started from here once that file has one with \`on: [push, manual]\`.`;
  if (state === "invalid") return `${path} on ${branch} is not valid. ${error?.line ? `Line ${error.line}: ` : ""}${error?.message ?? ""}`;
  if (pipelines.some(startable)) return null;
  if (pipelines.some(({ manual }) => manual)) return "The pipelines that can be started by hand use secrets or a GitHub token, and a run started by hand never gets any. Push to start them.";
  return `No pipeline on ${branch} is started by hand. Add \`manual\` to its \`on\` in ${path}, for example \`on: [push, manual]\`.`;
}
