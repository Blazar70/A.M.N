/** Fails when a script file, or a script inside an HTML page, does not parse. */
import fs from "fs";
import vm from "vm";
import { execFileSync } from "child_process";

const files = execFileSync("git", ["ls-files", "-co", "--exclude-standard"], { encoding: "utf8" })
  .split("\n")
  .filter((f) => /\.(m?js|html)$/.test(f) && fs.existsSync(f));

let failed = 0;
for (const file of files) {
  try {
    if (file.endsWith(".html")) {
      const html = fs.readFileSync(file, "utf8").replace(/<!--[\s\S]*?-->/g, "");
      for (const [, code] of html.matchAll(/<script>([\s\S]*?)<\/script>/g)) new vm.Script(code, { filename: file });
    } else {
      execFileSync(process.execPath, ["--check", file], { stdio: "pipe" });
    }
  } catch (err) {
    failed++;
    console.error(`${file}: ${err.stderr?.toString() || err.stack.split("\n").slice(0, 4).join("\n")}`);
  }
}
console.log(`${files.length} files checked, ${failed} with errors`);
process.exit(failed ? 1 : 0);
