import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const fixture = fileURLToPath(new URL("./test-installed-npm.py", import.meta.url));
const candidates = process.platform === "win32"
  ? [["py", "-3"], ["python"], ["python3"]]
  : [["python3"], ["python"]];

for (const [command, ...options] of candidates) {
  const version = spawnSync(command, [...options, "--version"], { encoding: "utf8" });
  if (version.status !== 0 || !/^Python 3\./.test(version.stdout.trim())) continue;
  const run = spawnSync(command, [...options, fixture, ...process.argv.slice(2)], { stdio: "inherit" });
  if (run.error) console.error(run.error.message);
  process.exit(run.status ?? 1);
}

console.error("Python 3 is required to test the installed npm package.");
process.exit(1);
