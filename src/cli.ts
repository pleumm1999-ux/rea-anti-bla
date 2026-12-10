import { resolve } from "node:path";
import { scanTarget } from "./scanner.ts";
import { cleanTarget } from "./cleaners/index.ts";
import { cleanAndVerify } from "./decide.ts";

const [, , cmd, target, outArg] = process.argv;

if (!cmd || cmd === "--help" || cmd === "-h") {
  console.log(`rea-anti-bla CLI
Usage:
  bun run src/cli.ts scan <path>
  bun run src/cli.ts clean <src> <dst>
  bun run src/cli.ts verify <path>
`);
  process.exit(0);
}

if (cmd === "scan" && target) {
  const report = scanTarget(resolve(target));
  console.log(JSON.stringify(report, null, 2));
  process.exit(0);
}

if (cmd === "clean" && target && outArg) {
  const report = cleanTarget(resolve(target), resolve(outArg));
  console.log(JSON.stringify(report, null, 2));
  process.exit(0);
}

if (cmd === "verify" && target) {
  const res = await cleanAndVerify(resolve(target), true);
  console.log(JSON.stringify(res, null, 2));
  process.exit(0);
}

console.error("Invalid arguments. Run with --help.");
process.exit(1);
