// Makes the npm packages from the released programs.
//
//   node release/npm.mjs <programs> <out>
//
// <programs> holds one folder for each target, named like the target. Only the
// targets found there become packages, so that it can be tried on one machine.
import { execFileSync } from "node:child_process";
import { chmodSync, cpSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const NAME = "@atcapital/heim";
const TARGETS = {
  "x86_64-unknown-linux-musl": ["linux", "x64"],
  "aarch64-unknown-linux-musl": ["linux", "arm64"],
  "x86_64-apple-darwin": ["darwin", "x64"],
  "aarch64-apple-darwin": ["darwin", "arm64"],
  "x86_64-pc-windows-msvc": ["win32", "x64"],
};

const [programs, out] = process.argv.slice(2).map((p) => resolve(p));
const here = dirname(fileURLToPath(import.meta.url));
const root = dirname(here);
const version = readFileSync(join(root, "Cargo.toml"), "utf8").match(/^version = "(.+)"$/m)[1];
const common = {
  version,
  license: "Apache-2.0",
  homepage: "https://github.com/BrunoAwdd/heimdall",
  repository: { type: "git", url: "git+https://github.com/BrunoAwdd/heimdall.git" },
  publishConfig: { access: "public" },
};

mkdirSync(out, { recursive: true });

function pack(folder, manifest) {
  writeFileSync(join(folder, "package.json"), JSON.stringify({ ...manifest, ...common }, null, 2) + "\n");
  cpSync(join(root, "LICENSE"), join(folder, "LICENSE"));
  // On Windows npm is a script, which only a shell can start.
  const shell = process.platform === "win32";
  execFileSync("npm", ["pack", "--silent", "--pack-destination", out], { cwd: folder, stdio: "inherit", shell });
}

const optionalDependencies = {};
for (const [target, [os, cpu]] of Object.entries(TARGETS)) {
  const file = os === "win32" ? "heim.exe" : "heim";
  const program = join(programs, target, file);
  if (!existsSync(program)) {
    console.error(`no program for ${target}`);
    continue;
  }
  const folder = join(out, "work", `${os}-${cpu}`);
  mkdirSync(folder, { recursive: true });
  cpSync(program, join(folder, file));
  // Archives and CI artifacts can lose this.
  chmodSync(join(folder, file), 0o755);
  cpSync(join(programs, target, "THIRD-PARTY-NOTICES.txt"), join(folder, "THIRD-PARTY-NOTICES.txt"));
  writeFileSync(join(folder, "README.md"), `The program of [${NAME}](https://www.npmjs.com/package/${NAME}) for ${os}-${cpu}. Install that one.\n`);
  const name = `${NAME}-${os}-${cpu}`;
  pack(folder, {
    name,
    description: `heim for ${os}-${cpu}`,
    os: [os],
    cpu: [cpu],
    files: [file, "THIRD-PARTY-NOTICES.txt"],
  });
  optionalDependencies[name] = version;
}
if (Object.keys(optionalDependencies).length === 0) {
  throw new Error(`no programs in ${programs}`);
}

const folder = join(out, "work", "heim");
mkdirSync(join(folder, "bin"), { recursive: true });
cpSync(join(here, "heim.js"), join(folder, "bin", "heim.js"));
chmodSync(join(folder, "bin", "heim.js"), 0o755);
cpSync(join(here, "npm-readme.md"), join(folder, "README.md"));
pack(folder, {
  name: NAME,
  description: "Your AI agent obeys any AGENTS.md it finds. heim makes sure it was yours.",
  keywords: ["ai-agents", "agents-md", "claude-code", "codex", "prompt-injection", "security", "skills"],
  bin: { heim: "bin/heim.js" },
  files: ["bin"],
  engines: { node: ">=18" },
  optionalDependencies,
});
