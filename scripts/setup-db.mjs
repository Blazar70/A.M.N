/**
 * Creates or updates the local database file. Runs before every `npm start`.
 * CHECKPOINT_DISABLE stops Prisma from checking online for updates.
 */
import { spawnSync } from "child_process";
import path from "path";
import { fileURLToPath } from "url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const cli = path.join(root, "node_modules", "prisma", "build", "index.js");

const result = spawnSync(process.execPath, [cli, "db", "push"], {
  cwd: root,
  env: { ...process.env, CHECKPOINT_DISABLE: "1", PRISMA_HIDE_UPDATE_MESSAGE: "1" },
  encoding: "utf8",
});
if (result.status !== 0) {
  console.error(result.stdout, result.stderr, result.error ?? "");
  process.exit(result.status || 1);
}
console.log("Local database ready");
