#!/usr/bin/env node
// Starts the heim program that npm installed for this system. Nothing is
// downloaded here and no install script runs: the program is in the package
// @atcapital/heim-<system>-<processor>.
"use strict";

const { spawnSync } = require("node:child_process");

const system = `${process.platform}-${process.arch}`;
const file = process.platform === "win32" ? "heim.exe" : "heim";
let program;
try {
  program = require.resolve(`@atcapital/heim-${system}/${file}`);
} catch {
  console.error(
    `heim: there is no program for ${system} in this installation.\n` +
      "Install again without --omit=optional, or build it from https://github.com/BrunoAwdd/heimdall",
  );
  process.exit(1);
}

const result = spawnSync(program, process.argv.slice(2), { stdio: "inherit" });
if (result.error) {
  console.error(`heim: ${result.error.message}`);
  process.exit(1);
}
if (result.signal) {
  process.kill(process.pid, result.signal);
}
process.exit(result.status ?? 1);
