/**
 * A whole deployment on this machine for the scripts that need one: the real controller, the built interface before it
 * and a Git server over SSH, in a directory of their own. Workers are added by the scripts, and `stop` leaves nothing.
 */
import { type ChildProcess, execFileSync, spawn } from "node:child_process";
import { copyFileSync, createWriteStream, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir, userInfo } from "node:os";
import path from "node:path";
import { expect } from "@playwright/test";
import { freePort, serving } from "./serving.ts";

export const BUSYBOX = "docker.io/library/busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662";

const AUTHOR = { GIT_AUTHOR_NAME: "Rui Tanaka", GIT_AUTHOR_EMAIL: "rui@example.invalid", GIT_COMMITTER_NAME: "Rui Tanaka", GIT_COMMITTER_EMAIL: "rui@example.invalid", GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_NOSYSTEM: "1" };

/** What stands between this machine and a deployment in use: the name people open, and what the processes need to find it and GitHub. */
interface Outside {
  publicUrl: string;
  env: (dir: string) => Record<string, string>;
}

/** `binary`: the path that the script was given. */
export async function whole(binary: string | undefined, outside?: Outside) {
  const sentinel = path.resolve(binary ?? "");
  if (!binary || !existsSync(sentinel)) throw new Error(`usage: node ${path.relative(process.cwd(), process.argv[1]!)} <path of the sentinel binary>`);
  // Without it the worker connects, and no job ever starts.
  if (!existsSync(process.env.SENTINEL_AGENT ?? path.join(path.dirname(sentinel), "sentinel-agent"))) throw new Error("no sentinel-agent: docs/development.md says how to build it");

  const dir = mkdtempSync(path.join(tmpdir(), "sentinel-web-"));
  const at = (...parts: string[]) => path.join(dir, ...parts);
  const [apiPort, linkPort, sshPort, webPort] = [await freePort(), await freePort(), await freePort(), await freePort()];
  const origin = `http://127.0.0.1:${webPort}`;
  const env = { ...process.env, ...outside?.env(dir) };
  const api = `http://127.0.0.1:${apiPort}`;
  const children: { name: string; process: ChildProcess }[] = [];
  let over = false;
  let web: Awaited<ReturnType<typeof serving>> | null = null;

  /** Runs until the end, and its log goes to a file that a failure shows the end of. */
  function start(name: string, command: string, args: string[]) {
    const child = spawn(command, args, { cwd: dir, env, stdio: ["ignore", "pipe", "pipe"] });
    const log = createWriteStream(at(`${name}.log`));
    child.stdout.pipe(log);
    child.stderr.pipe(log);
    child.on("exit", (code) => over || console.error(`${name} ended early with ${code}`));
    children.push({ name, process: child });
  }

  /** Ends once the process has written `text` to its log. */
  async function says(name: string, text: string) {
    await expect.poll(() => (existsSync(at(`${name}.log`)) ? readFileSync(at(`${name}.log`), "utf8") : ""), { timeout: 60_000, message: `${name} never said ${text}` }).toContain(text);
  }

  const run = (command: string, args: string[], input?: string, more: Record<string, string> = {}) =>
    execFileSync(command, args, { cwd: dir, encoding: "utf8", input, env: { ...env, ...more }, stdio: ["pipe", "pipe", "inherit"], timeout: 120_000 }).trim();
  /** The same without holding this process up, for what comes back to it. */
  const aside = (args: string[], input: string) =>
    new Promise<void>((resolve, reject) => {
      const child = spawn(sentinel, args, { cwd: dir, env, stdio: ["pipe", "ignore", "inherit"], timeout: 120_000 });
      child.on("error", reject).on("exit", (code) => (code === 0 ? resolve() : reject(new Error(`sentinel ${args.slice(0, 3).join(" ")} ended with ${code}`))));
      child.stdin.end(input);
    });
  const admin = (...args: string[]) => run(sentinel, ["admin", ...args, "--data-dir", at("controller")]);
  /** Git in one of the directories here, as an author of its own. */
  const gitIn = (name: string, ...args: string[]) => run("git", ["-C", at(name), ...args], undefined, AUTHOR);

  /** An empty repository on the Git server, and a clone of it to work in. */
  function repository(name: string, work: string) {
    run("git", ["init", "-q", "--bare", "--initial-branch=main", at(`${name}.git`)]);
    run("git", ["init", "-q", "--initial-branch=main", at(work)]);
  }
  /** What the controller has to be told of the Git server. */
  const server = () => ({
    server: `ssh://${userInfo().username}@127.0.0.1:${sshPort}`,
    remote: (name: string) => `ssh://${userInfo().username}@127.0.0.1:${sshPort}${at(`${name}.git`)}`,
    key: readFileSync(at("ssh/deploy"), "utf8"),
    trust: `[127.0.0.1]:${sshPort} ${readFileSync(at("ssh/host.pub"), "utf8").trim()}`,
  });

  async function begin() {
    mkdirSync(at("ssh"), { mode: 0o700 });
    for (const name of ["host", "deploy"]) run("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-C", "", "-f", at("ssh", name)]);
    copyFileSync(at("ssh/deploy.pub"), at("ssh/authorized_keys"));
    writeFileSync(
      at("ssh/sshd_config"),
      ["Port " + sshPort, "ListenAddress 127.0.0.1", "HostKey " + at("ssh/host"), "AuthorizedKeysFile " + at("ssh/authorized_keys"), "PidFile none", "PasswordAuthentication no", "KbdInteractiveAuthentication no", "UsePAM no", "StrictModes no", ""].join("\n"),
    );
    start("sshd", "/usr/sbin/sshd", ["-D", "-e", "-f", at("ssh/sshd_config")]);

    mkdirSync(at("controller"), { mode: 0o700 });
    writeFileSync(at("server.toml"), `data_dir = "${at("controller")}"
log_format = "json"
listen = "127.0.0.1:${linkPort}"
api_listen = "127.0.0.1:${apiPort}"
public_url = "${outside?.publicUrl ?? origin}"

[workers]
releases = "${at("releases")}"
mirror = "https://downloads.example.invalid"
${outside ? `address = "127.0.0.1:${linkPort}"
` : ""}`);
    // Without a release to install nobody gets a command. This one is only named: the workers are already here.
    mkdirSync(at("releases"));
    const [version] = run(sentinel, ["--version"]).match(/\d+\.\d+\.\d+[\w.-]*/)!;
    writeFileSync(at("releases/SHA256SUMS"), ["x86_64", "aarch64"].map((arch) => `${"0".repeat(64)}  sentinel-${version}-${arch}-linux-worker.tar.gz\n`).join(""));
    start("controller", sentinel, ["server", "--config", at("server.toml")]);
    await says("controller", "api_listening");
    web = await serving(webPort, { SENTINEL_API: api });
  }

  /** Adds this machine as a worker with the secret of an enrollment, and ends when it can run jobs. */
  async function worker(name: string, secret: string) {
    mkdirSync(at(name), { mode: 0o700 });
    await aside(["worker", "enroll", "--controller-url", outside?.publicUrl ?? api, "--name", name, "--config", at(`${name}.toml`), "--data-dir", at(name)], secret);
    start(name, sentinel, ["worker", "--config", at(`${name}.toml`), "--log-format", "json"]);
    await says(name, "executor_ready");
  }

  /** The end of what each process wrote. */
  function logs() {
    for (const { name } of children) console.error(`--- the end of ${name}.log
${readFileSync(at(`${name}.log`), "utf8").split("\n").slice(-12).map((line) => line.slice(0, 300)).join("\n")}`);
  }

  async function stop() {
    over = true;
    web?.stop();
    // The workers first: they end their jobs and say so.
    for (const { process: child } of children.reverse()) {
      if (child.exitCode !== null || child.signalCode !== null) continue;
      const ended = new Promise((resolve) => child.once("exit", resolve));
      child.kill("SIGTERM");
      await Promise.race([ended, new Promise((resolve) => setTimeout(resolve, 30_000).unref())]);
      child.kill("SIGKILL");
    }
    // Files that a job wrote belong to its own user ids, so only Podman can remove them.
    try {
      rmSync(dir, { recursive: true, force: true });
    } catch {
      run("podman", ["unshare", "rm", "-rf", dir]);
    }
  }

  return { dir, at, origin, aside, admin, gitIn, repository, server, webPort, begin, worker, logs, stop };
}
