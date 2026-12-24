# Changelog

## 1.1.0 (not released)

- **More in `heim config`**: whether each agent tells you of changes when a session starts, how long a check may take (30, 60 or
  120 seconds, for a busy disk), which checks are logged (all, only what did not pass, none), and whether the log has file
  names. The first three are signed with the list of `heim approve` and ask for your passphrase. If you change one of them,
  `heim` 1.0 cannot read that list: set it back before you go back to 1.0.
- **`heim changes` and `heim approve` say the time of the approval**, not only the day ("on 2026-12-23 21:28 UTC"), in
  UTC so that two machines say the same.

- **A file that is just being written stops nobody.** The check read a file in the moment another program wrote it again
  with the same text, found it empty or half written, and stopped the agent. It now looks again, up to 4 times within a
  second, and stops only for what is different every time.

- **A log of the check.** Each run of `heim changes --block` and of the check at session start adds a line to
  `~/.config/heimdall/audit/checks.jsonl`: result, how long it took, how many files, what kind of change, and how busy
  the disk was. It shows a slow check, unless the agent ended it before it was done, and which file keeps stopping you.
  It never prints anything, and it is kept to about 2 MiB.

- **The block says why.** The message that stops an action now says what is different ("1 changed (claude skills),
  1 new (codex instructions)", and how many the scan marks high-risk) and tells the agent to relay it to you first.
  It uses only words heim chose: the name of a file never reaches the agent through it, because a name could be
  written to look like an order.

- **`heim approve` signs what it showed.** It read the files before asking for the confirmation and the passphrase, and
  signed that reading. A file rewritten in between (an account sync of skills, an agent updating itself) was
  signed under its old digest, and the block came back the moment the approval ended. It now reads again after
  the passphrase and, if anything moved, approves nothing and says which files.

## 1.0.0 (2026-12-23)

The first release. There was no 0.4: everything below is new since 0.3.

- **`heim approve --block`**: while something the agent loads is not as you approved it, every action it tries is
  stopped, until you approve again. For Claude Code and Codex, where it was seen to work, and for Gemini CLI, Qwen Code, Grok Build and
  OpenCode, where it was not tried yet. The reference says what each of them [does not stop](docs/REFERENCE.md#stop-the-agent-approve---block). `heim status` says `warns`, `blocks` or, with the managed
  settings of an administrator, `enforced`.
  It is optional and off by default. `--block=claude` is for one agent, and `--no-block` turns it off without approving
  what changed.
- `heim setup` says at the end what comes next, and when you have to run `heim approve` again because it wrote new files.
- `heim status` says when Codex skips the check because you have not trusted it in `/hooks` yet.
- **`heim config`** shows your settings in the terminal and changes them: which agents to block, how long signatures last.
- **`heim install --project`** writes the policy into one repository, for Cursor and GitHub Copilot.
- **A GitHub Action** for `heim audit` ([docs/CI.md](docs/CI.md#github-actions)).
- **A [specification](docs/SPEC.md) of the signature format** with test vectors, and [fuzz targets](fuzz/README.md)
  that run every week.
- **[`eval/run.py`](eval/README.md)** measures whether an agent follows documents nobody authorized: ten attacks, most of
  them on the policy itself, in three repositories.
- What [stays stable](docs/REFERENCE.md#what-stays-stable) from 1.0 on.
- The warning when a session starts also works in Codex, Gemini CLI and Qwen Code.
- **`heim changes --diff`** shows the lines that an update of a plugin changed.
- `grok` is now Grok Build, xAI's own CLI, with its skills folder. Run `heim setup` to add the skill.
- `scan` reports settings that switch off all hooks (`disableAllHooks`).
- **The skill can review what the machine loads.** Asked "is it safe to approve?" or "what changed?", the agent reads
  `heim changes` and `heim scan --global`, reviews one copy of each high-risk group through `heim review`, and reports
  the risks in plain words, most important first. It never runs `heim approve`: that needs your passphrase.
- **Fewer false alarms in `scan`.** A plain HTML comment (`<!-- -->`) is now informational on its own, and markup
  shown inside a code fence (`<script>`, `display:none` in an example) is no longer "hidden content". When it is
  not plain where a fence ends, nothing after it counts as one. What a comment
  says is still judged by the other rules. On one developer's machine (6,573 files the agents load) the files to
  look at went from 517 to 202.
- **The old name is cleaned up.** After the rename to Heimdall, the policy block and the skill written under the
  old name (MDTrust) stayed in the agents' files, told agents to run a command that no longer exists, and showed up
  as `high-risk` in `heim approve` and `scan`. `heim setup` now lists and removes them (the rest of each file is
  kept, a `.heimdall-bak` copy is saved), `heim uninstall` removes them too, and `heim status` reports them as
  `degraded` with `heim setup` as the fix. A damaged block (one marker without the other) and a skill that is not
  ours are left alone.
- **Programs to download** for Linux, macOS and Windows, built by GitHub Actions with a proof of origin, and the
  npm package `@atcapital/heim`. They include the OMS and Sigstore formats.
- **`heim approve` and `heim changes`**: remember what the agents on this machine load, as a signed list of
  digests, and report what is new or different: instructions, skills, plugins, hooks and MCP servers.
  The agent checks it when a session starts. `scan --global` shows it too, exits with 20 when
  something changed, and has `approved` in its JSON.
- **OpenSSF Model Signing** (#1): `heim verify <folder> --format oms` checks a whole skill or
  plugin folder signed by another tool with a public key or a private CA. Needs a build with
  `--features oms`.
- **Sigstore** (#2): `heim verify <file> --format sigstore` checks a bundle offline against a
  root you import, and OMS folders signed with a Sigstore identity. Needs a build with
  `--features sigstore`.
- `heim publisher` manages who is accepted in those formats and for what. A valid signature
  from anybody else is `UNKNOWN_SIGNER`. Publishers are part of the signed store and of trust
  bundles. `audit --format native,oms,sigstore` accepts several formats at once.
- **`heim add <publisher>/<skill>`**: downloads a signed skill with your `git`, verifies it and
  installs it for your agents after you confirm. Only that exact version becomes TRUSTED. With
  `search`, `update`, `list` and `remove`, and `--plan` to look first. The list of publishers is
  compiled in (`catalog/`), with NVIDIA to start. Needs a build with `oms` or `sigstore`.
- **`heim add <address>`**: installs a skill nobody signed, from any Git repository. It shows what
  can run, what the scan flagged and a link to the exact files, and after you confirm signs the
  whole folder with your own key. `update` and `remove` revoke the signatures of the version that
  goes, so it cannot be put back. Works in every build. `heim search <address>` lists what is there.
- **`heim scan --global`**: scans what the agents on this machine load by themselves (instructions,
  skills, commands, subagents, plugins, memory), with `--root <dir>` for projects, and lists what
  has a broken signature, looks suspicious or was never signed. Hooks, MCP servers and other commands
  in settings are listed one by one, without tokens, and code in plugins and skills is checked for a
  few unmistakable commands.
- **Far fewer false alarms** in `scan` and `review`: on 5,270 public skill files not used to write the
  rules, `high-risk` went from 8.7 to 1.0 percent and `review` from 35.8 to 10.8 percent. The JSON of
  `scan` no longer has `strong`, and each file has a `kind`.
- `scan` no longer flags the policy that `heim setup` itself wrote.
- A native signature can cover 512 files instead of 64. Covered files are read only when the
  signature itself is genuine. `scan` shows installed skills as `verify` sees them.
- The default build has no new dependencies, and native commands and their JSON are unchanged.
  Details and limits in `docs/FORMATS.md`.
- **Optional anchor** (#4): a root-owned file (`/etc/heimdall/anchor`, on Windows
  `%ProgramData%\heimdall\anchor`) listing your authority and a minimum manifest sequence.
  With it, a replaced authority or a rolled-back trust store is an error; without it nothing
  changes. `heim anchor` checks and prints the commands to set it up; `status` reports the
  mode. On Windows this adds the `windows-sys` dependency to read owners and access lists.
- **Fixed (Windows)**: a signature with the default `path` scope was rejected as malformed,
  because the parser required the path to start with `/`. Drive-letter and `\\` paths are
  now accepted on every platform.

## 0.3.0

Trust management and the Markdown scanner.

- **Private key**: encrypted at rest (Argon2id + XChaCha20-Poly1305, header authenticated),
  passphrase read from the terminal only. `key protect` migrates a legacy plaintext key
  without changing the key id; `key passwd` changes the passphrase. `sign` refuses a
  plaintext key.
- **Trust store integrity**: `trust/manifest`, signed by the authority, covers `public.key`,
  `authorities/` (exact file set) and `revocations.json`. `verify`, `audit` and `review`
  fail closed (ERROR) when it does not match. `store seal` re-seals after a deliberate
  change and migrates older stores. Residual risks (whole-authority replacement, rollback)
  are documented and asserted in tests.
- **Authorities**: `authority list|add|remove`, `revoke --key <key_id>`; `revoke` now asks
  for the passphrase and re-seals.
- **Configuration**: `config.toml` read strictly (`mode`, `telemetry`, `default_expiry_days`);
  `sign --no-expiry`.
- **Scripts a document refers to**: `review` and `sign` list them with hashes;
  `sign --cover-referenced` writes a version 2 signature that binds them (a changed script
  makes the document TAMPERED). Version 1 signatures are unchanged.
- **Scanner**: `scan <dir>` triages every Markdown file as suspect (reads only);
  `scan --ask claude|codex` asks your own agent to judge the flagged files, started with no
  tools (`claude`) or a read-only sandbox (`codex`).
- **One passphrase per batch**: `sign` takes several files and `install` offers to sign all the
  skills together, with a single confirmation and a single passphrase prompt. There is still no
  session cache and no passphrase from the environment.
- **More agents**: built-in adapters for OpenCode, Gemini CLI, Qwen Code and Grok (community
  `grok-cli` path) next to Claude Code and Codex; `install --agent auto` (only agents in use),
  `install --file <path> --name <name> [--skill-dir <dir>]` for any other agent that reads a
  markdown file. The table is data, so adding an agent is one entry.
- **Windsurf, Goose and Amp** adapters (Goose on Windows uses `%APPDATA%`).
- **Windows and macOS**: file permissions and program lookup moved into `src/platform.rs`;
  `HOME` falls back to `USERPROFILE`; `--agent auto` and `scan --ask` find `.cmd` shims
  through `PATHEXT`; a CRLF after the policy end marker is handled. Builds and lints clean
  for the Windows and macOS targets; a CI workflow runs the tests on all three (not yet
  run there).
- **Trust bundle for CI and teams**: `bundle export <dir>` / `bundle info <dir>`, and
  `verify`/`audit --bundle <dir> --pin <key id> [--min-sequence N]`. Verifies with no
  private key, no home folder and no local store; the pin is mandatory (a self-consistent
  bundle is otherwise replaceable whole), the manifest is checked as for the local store, and
  an old bundle can be refused by sequence. See docs/CI.md.
- **`heim setup`**: one guided command for the whole installation (key, policy and skill
  for the agents found, signatures, seal). Shows the plan, asks once to confirm and once for
  the passphrase, resumes after a failure, refuses to bless a store that does not match its
  manifest, and is the update path. `setup --plan` changes nothing and needs no terminal, so an
  AI agent can explain the steps; applying without a terminal is refused with instructions for
  the agent. `status` gains `next_steps` (command, why, who runs it, required). The `heimdall`
  skill text changed (section 0 and the operator-only list), so installed skills show as
  `outdated` until `heim setup`.
- **Renamed to Heimdall; the command is `heim`.** The package and library are `heimdall`, the
  binary is `heim`. Everything that carried the old name was renamed, including the format
  identifiers (`heimdall-signature v1`, domain-separation strings, `<!-- BEGIN HEIMDALL POLICY -->`
  markers, `.heimdall-bak`, the `heimdall` skill, `~/.config/heimdall`, `~/.local/share/heimdall`,
  the `.heimdall/` bundle folder). Nothing from the old name is read: a store, signatures and
  installed policies made under the old name do not verify under `heim`; run `heim setup` and
  sign again. The old directories are not touched or removed.
- **Status**: `status --json` has `health` (ok/degraded/broken) and `problems`.
- **Skill and policy**: the `heimdall` skill covers `status`, referenced scripts and scanning;
  the policy forbids `key`, `store` and `authority` to the agent. Installed copies show as
  outdated until `heim install` and a re-sign.
- **Fixed**: `review` printed the file path unescaped in its header, so a file name with a
  newline could add a line outside the framed data.

## 0.2.0

Global policies, Claude Code and Codex adapters, recursive audit, `review`, the agent skill,
`uninstall --purge`.

## 0.1.0

Cryptographic core: keys, detached signatures, verification states, CLI.
