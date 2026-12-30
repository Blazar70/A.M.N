import fs from "fs";

export default async function globalTeardown() {
  const dir = process.env.AMN_TEST_DIR;
  try {
    if (dir) fs.rmSync(dir, { recursive: true, force: true });
  } catch {
    // Windows can keep the file open a moment longer; the temp folder is cleaned later.
  }
}
