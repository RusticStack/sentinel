/**
 * `next dev` on the fake controller, for building pages:
 *
 *     UGLY=1 PORT=4601 node test/dev.ts     # user "dana", password "correct horse"
 *
 * The controller listens 1000 ports above and changes with `POST /__fake/...` there. `UGLY` is as in `test/serve.ts`.
 */
import { spawn } from "node:child_process";
import path from "node:path";
import { fakeController } from "./fake/controller.ts";
import { uglyFrom } from "./fake/ugly.ts";

const port = Number(process.env.PORT ?? 4310);
const web = path.join(import.meta.dirname, "..");
fakeController({ ugly: uglyFrom(process.env.UGLY) }).server.listen(port + 1000, "127.0.0.1");
spawn(process.execPath, [path.join(web, "node_modules/next/dist/bin/next"), "dev", "-H", "127.0.0.1", "-p", String(port)], {
  cwd: web,
  stdio: "inherit",
  env: { ...process.env, SENTINEL_API: `http://127.0.0.1:${port + 1000}` },
}).on("exit", (code) => process.exit(code ?? 1));
