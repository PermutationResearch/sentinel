#!/usr/bin/env node
// Bootstraps sentinel-probe.ts via tsx so the package works without a build step.
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { spawnSync } from "node:child_process";

const __dirname = dirname(fileURLToPath(import.meta.url));
const pkgDir = join(__dirname, "..");

// Resolve tsx — prefer local install inside the package, fall back to global
const require = createRequire(import.meta.url);
let tsxBin;
try {
  tsxBin = require.resolve("tsx/dist/cli.mjs", { paths: [pkgDir] });
} catch {
  tsxBin = "tsx"; // fall back to PATH
}

const result = spawnSync(
  process.execPath,
  [tsxBin, join(pkgDir, "sentinel-probe.ts"), ...process.argv.slice(2)],
  { stdio: "inherit" },
);

process.exitCode = result.status ?? 1;
