/** Why a job could not begin, and what to do about it. The controller and the worker state it in one line. */
export interface Trouble {
  title: string;
  /** Their own words, where they say more than the title. */
  detail: string | null;
  remedy: string;
  /** The remedy is on the page of the organization's secrets. */
  secrets: boolean;
}

export function troubleOf(message: string | null | undefined): Trouble | null {
  const text = message?.trim() ?? "";
  const [, secret, why = ""] = /^secret (\S+): ([\s\S]+)$/.exec(text) ?? [];
  if (secret) {
    const set = { detail: null, remedy: "An administrator of the organization sets it. Then run the job again.", secrets: true };
    if (why.startsWith("not set")) return { title: `The secret ${secret} is not set for this job`, ...set };
    if (why === "deleted" || why === "revoked") return { title: `The secret ${secret} was ${why}`, ...set };
    if (why.startsWith("given only")) return { title: `This job does not get the secret ${secret}`, detail: null, remedy: `It is ${why.replaceAll("`", "")}.`, secrets: true };
    if (why.startsWith("withheld")) return { title: `This run does not get the secret ${secret}`, detail: null, remedy: `It is ${why}.`, secrets: false };
    return { title: `The secret ${secret} cannot be used`, detail: why, remedy: "An administrator of the organization changes it. Then run the job again.", secrets: true };
  }
  const pull = /^(?:preparation: )?image pull: ([\s\S]+)$/.exec(text)?.[1];
  if (!pull) return null;
  const of = (title: string, remedy: string): Trouble => ({ title, detail: pull, remedy, secrets: false });
  if (/toomanyrequests|too many requests|rate limit/i.test(pull)) return of("The registry limits how often it may be asked", "A login in registry_auth, or a mirror of your own, has a limit of its own.");
  // Registries do not tell a private image from one that does not exist.
  if (/unauthorized|authentication required|access to the resource is denied|\bdenied\b|\b40[13]\b/i.test(pull)) return of("The registry does not give out this image", "Either its name is wrong, or it is private: then name a secret with a login in registry_auth.");
  if (/manifest unknown|name unknown|not found|\b404\b/i.test(pull)) return of("The registry does not have this image", "Correct the name, the tag or the digest in the pipeline.");
  if (/no such host|sent nothing|not complete after|timeout|connection (refused|reset)|network is unreachable/i.test(pull)) return of("The worker could not get the image from the registry", "The registry was not reached, or was too slow. Run the job again, and look at the network of the worker if it stays so.");
  return of("The image could not be pulled", "Correct the image in the pipeline, or run the job again if its registry had a fault.");
}
