/** Gives each test run its own empty database, so tests never touch real data. */
import { execFileSync } from "child_process";
import fs from "fs";
import os from "os";
import path from "path";

export default async function globalSetup() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "amn-test-"));
  process.env.AMN_DB_FILE = path.join(dir, "test.db");
  process.env.AMN_TEST_DIR = dir;
  delete process.env.SESSION_SECRET;
  execFileSync(process.execPath, ["scripts/setup-db.mjs"], { stdio: "inherit" });
}
