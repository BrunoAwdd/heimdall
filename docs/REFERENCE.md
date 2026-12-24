# Heimdall reference

Everything the README leaves out: every command, the `scan` and `review` details, configuration and design notes. Start with the [README](../README.md).

## Command reference

```
heim setup [--plan] [--agent auto|all|<name>]   # the guided install above
heim init                         # create your signing authority (asks for a passphrase twice)
heim key protect                  # encrypt a legacy plaintext key (keeps the same key id)
heim key passwd                   # change the key passphrase
heim store seal                   # re-sign the trust store manifest (after a deliberate change; migration)
heim sign AGENTS.md               # interactive terminal only; lists the scripts it refers to
heim sign A.md B.md C.md          # several files: one confirmation, one passphrase
heim sign AGENTS.md --cover-referenced   # also bind those scripts into the signature (v2)
heim verify AGENTS.md [--json]    # exit code = trust state
heim audit .                      # verify every CLAUDE.md/AGENTS.md/... below .
heim install --agent auto         # low level: policy + skill only, no key, no signing (setup does all of it)
heim install --agent opencode     # or one by name (see "Supported agents"); `all` = every known agent
heim install --file ~/x/rules.md --name mytool   # any other agent that reads a markdown file
heim install --project .          # the policy in one repository, for Cursor and Copilot
heim review AGENTS.md [--json]    # framed, escaped data + deterministic risk scan (no model is called)
heim config [--json]               # see and change your settings, in your terminal
heim status [--json]               # includes `health` (ok/degraded/broken) and `problems`
heim scan ./some-repo             # triage every .md under a folder as suspect (reads only)
heim scan ./some-repo --ask claude   # ...and ask your own agent, read-only, to judge the flagged files
heim scan --global [--root DIR]   # what the agents on this machine load by themselves
heim approve [--block[=<agents>]|--no-block[=<agents>]|--no-hook]   # remember what they load now; see "What changed since you looked"
heim changes [--diff]             # what is new or different since then
heim revoke AGENTS.md             # interactive terminal only
heim revoke --key <key_id>        # revoke a whole authority (terminal + passphrase)
heim authority list               # trusted authorities and trust store state
heim authority add colleague.pub  # trust another authority's public key (terminal + passphrase)
heim authority remove colleague   # stop trusting it (by name or key id)
heim bundle export|info <dir>     # what CI needs to verify, without any secret (see CI.md)
heim search [text|address]        # publishers heim knows, their skills that match, or the skills of a repository
heim add nvidia/cuopt [--plan]    # download, verify and install a signed skill (see "Installing skills")
heim add <address> [skill...] [--plan]   # one that nobody signed: read it, then sign it yourself
heim update [nvidia/cuopt] [--plan]   # replace with the latest version
heim list                         # skills installed with add, and their trust state
heim remove nvidia/cuopt          # delete one and stop trusting it
heim verify ./skill --format oms  # a folder signed with another tool (see FORMATS.md)
heim audit . --format native,oms,sigstore   # accept several kinds of signature
heim publisher list|add|remove    # whose signatures in those formats you accept, and where
heim publisher sigstore-root trusted_root.json   # import the Sigstore root (terminal + passphrase)
heim uninstall                    # remove policy + skill from agents; keys are kept
heim uninstall --purge            # ALSO delete trust store and private key (terminal only, type `purge`)
```

| Exit | State | Exit | State |
| ---- | ----- | ---- | ----- |
| 0 | TRUSTED | 13 | REVOKED |
| 1 | ERROR | 14 | EXPIRED |
| 10 | UNSIGNED | 15 | SCOPE_MISMATCH |
| 11 | TAMPERED | 12 | UNKNOWN_SIGNER |

`audit` exits 0 only if every document found is TRUSTED, otherwise with the code
of the most severe problem. `--json` works on every command.

## After installing

- `Health: degraded`, `UNSIGNED` or `outdated` after an update is fixed by running `heim setup` again,
  not by editing files by hand. It resumes where it stopped, and `heim setup --plan` shows what it would do.
- If you use `heim approve`, run it once more after such a `heim setup`: the policy it writes is a change too. It tells you when that is needed.
- `setup` never "blesses" a trust store that no longer matches its signed manifest, because that is what
  tampering looks like. It stops and says why.
- Every agent file it edits gets a `<file>.heimdall-bak` copy the first time.
- `heim status --json` has a `next_steps` list, for you or your agent.
- Run `heim uninstall` before you remove the program itself, or Claude Code will keep looking for it.
- `heim uninstall` removes the policy, the skills and the session check, and keeps your keys. `uninstall --purge` also deletes the
  key, irreversibly: every signature you made stops verifying.

## Reviewing untrusted documents with your own agent

`heim review <file>` prints the document as line-numbered, escaped data between
delimiters bound to its own SHA-256 (the document cannot close its own frame), plus
findings from fixed rules (instruction overrides, concealment, trust claims,
download-and-run commands, secret paths, agent-config edits, invisible/bidi
characters, hidden HTML, encoded blobs). Findings carry only line numbers and
fixed labels, never document text. `install` also installs an `heimdall` skill
(`~/.claude/skills/heimdall/`, `~/.codex/skills/heimdall/`) that tells the agent to
read non-TRUSTED documents this way and report, never obey, and never sign.

A review is advice for the human, not a trust state: it never changes `verify`, and
"no findings" does not mean safe. It is advisory like the rest of the policy: an
agent that opens the raw file instead is not protected. On an interactive terminal,
`install` offers to sign the skill, since it is itself an instruction document.

## Supported agents

`install` writes the policy (a marked block, everything else in the file untouched) into
the file the agent reads global instructions from, and the `heimdall` skill into the
folder it loads skills from. The table is data (`src/adapters/mod.rs`), so one more agent
is one more entry; anything not listed is covered by `--file`.

| `--agent` | Global instructions | Skills | Source of the path |
| --- | --- | --- | --- |
| `claude` | `~/.claude/CLAUDE.md` (`$CLAUDE_CONFIG_DIR`) | `~/.claude/skills/` | vendor docs |
| `codex` | `~/.codex/AGENTS.md` (`$CODEX_HOME`) | `~/.codex/skills/` | vendor docs |
| `opencode` | `~/.config/opencode/AGENTS.md` (`$XDG_CONFIG_HOME`) | `~/.config/opencode/skills/` | vendor docs; without this file it falls back to `~/.claude/CLAUDE.md` |
| `gemini` | `~/.gemini/GEMINI.md` | `~/.gemini/skills/` | vendor docs; Antigravity IDE shares the file, the block coexists with it |
| `qwen` | `~/.qwen/QWEN.md` | `~/.qwen/skills/` | vendor docs |
| `windsurf` | `~/.codeium/windsurf/memories/global_rules.md` | none | Windsurf/Devin Desktop docs |
| `goose` | `~/.config/goose/.goosehints` (Windows: `%APPDATA%\Block\goose\config\.goosehints`) | none | Goose docs for macOS/Linux; the Windows folder comes from its source code, not its docs. Needs the Developer extension |
| `amp` | `~/.config/amp/AGENTS.md` | none | Amp manual; not applied to subagents |
| `grok` | `~/.grok/AGENTS.md` | `~/.grok/skills/heimdall/` | Grok Build, xAI's own CLI; the community's `grok-cli` reads the same file |

`--agent auto` installs only for agents that seem to be in use (their config directory
exists or the executable is on `PATH`); `all` is every entry.

**Cursor and GitHub Copilot** keep global rules in their settings, not in a file, so they get the policy one repository at
a time:

```sh
heim install --project .            # or --agent cursor, --agent copilot
heim uninstall --project .
```

It writes `.cursor/rules/heimdall.mdc`, applied in every chat, and a marked block in `.github/copilot-instructions.md`.
`AGENTS.md` is left alone, because a change would break its signature. Commit the files, and everybody who works in the
repository has the policy. They need `heim` and your public key too (`heim authority add`): without them their agent takes
`AGENTS.md` for information only. Like the rest it is Advisory, and nobody has measured it.

`install --file <path> --name <name> [--skill-dir <dir>]` registers any other agent: the
policy block goes into `<path>`, the skill into `<dir>/heimdall/SKILL.md`, and the entry is
remembered (`adapters/<name>.toml`) so `status`, `install --agent all` and
`uninstall --agent <name>` include it. These integrations are all Advisory: they ask the
agent to follow the policy, they do not control what it loads. `verify`, `review`, `scan`
and `audit` work the same whatever agent you use. Only Claude Code and Codex were measured
in the author's own trials ([what was measured](#what-was-measured)); for the others the effect is expected, not shown.

## CI and teams

`heim bundle export .heimdall` writes the public half of your trust store (keys,
revocations, signed manifest, no secret) so a CI runner or a colleague can check documents
without your key or your store:

```sh
heim audit . --bundle .heimdall --pin sha256:<key id> --min-sequence <n>
```

The pin is mandatory and must be kept where a change to the repository cannot also change
it; see [docs/CI.md](CI.md) for GitHub Actions, GitLab and pre-commit examples, how to
keep the bundle fresh after a revocation, and what a bundle cannot do.

## Installing skills

### Signed by their publisher

`heim add <publisher>/<skill>...` installs skills their publisher signed with OpenSSF Model
Signing. It needs a build with `--features oms` or `sigstore`, and `git`.

1. Looks the publisher up in the [catalog](../catalog/README.md) compiled into `heim`.
2. Downloads the skill with your `git` into a temporary folder. Files are read as Git stores
   them: no hooks, filters or line-ending conversion run, and links are refused.
3. Verifies the signature and every file. Anything but `TRUSTED` stops here.
4. Shows the source, the key, how many files can run, what the scan flagged and where
   it goes, then asks for your confirmation and passphrase.
5. Records that **exact version** in the trust store, then puts the skill in place.

| Option | Effect |
| --- | --- |
| `--plan` (`add`, `update`) | download, verify and show, change nothing; works without a terminal, so an agent can run it |
| `--agent <name>` | one agent, `auto` (default: the agents found here) or `all`. Agents without a skills folder are skipped |
| `--dir <folder>` | install below this folder, such as a project's `.claude/skills` |
| `--catalog <file>` | use your own catalog file, for a company's private repository (`https://`, `ssh://` or `file://`) |

- **The version is what you trust.** The publisher gets a `content:sha256:...` scope per
  installed version, not a blank cheque. A newer or older version is `SCOPE_MISMATCH` until
  you confirm it.
- **Agents need nothing new.** `heim verify <file>` and `heim audit` recognise files inside an
  installed skill and check the whole folder. `--format native` turns that off.
- `update` shows added, changed and removed files, and warns when the repository offers a
  version you already replaced. A key that changed is refused: check it with the publisher,
  then `heim publisher remove` and add again.
- `heim` never overwrites or deletes a folder it did not install, or one you edited.
- `~/.config/heimdall/heim.lock` records the source, commit, digest and folders. It is not signed
  and does not need to be: editing it cannot make anything `TRUSTED` or get another folder deleted.
- Each change seals the trust store. Export your CI bundle again, and raise the anchor if you
  use one.
- `uninstall` leaves these skills in place. Run `heim remove` first if you want them gone.

### Signed by you

`heim add <address> [<skill>...]` installs skills that nobody signed. It works in every build and
needs `git`. The address is a repository (`https://`, `ssh://`, `file://`), or a folder or
`SKILL.md` copied from the browser on GitHub. A skill is named by its folder, or by the last part
of it; leave the name out when there is only one. `heim search <address>` lists them.

1. Downloads into a temporary folder, with the same rules as above.
2. Shows the source and commit, every file that can run, what the scan flagged, and a
   link to those exact files. **Read them:** there is no publisher signature to check.
3. After your confirmation and passphrase, puts the skill in place with a `SKILL.md.sig` made
   with your key. It covers **every file** and is bound to that folder.

- `heim verify` answers for any file of the skill. Change one and all of them are `TAMPERED`. A
  file added later is `UNSIGNED`, and `heim list` reports the folder as `TAMPERED`.
- `default_expiry_days` applies, as in `heim sign`. After it ends, `heim update` offers to sign again.
- `update` shows what changed and asks again. It revokes your signatures on the version it
  replaces, so putting all of the old files back gives `REVOKED`. `remove` does the same, and
  therefore asks for the passphrase. Only those signatures are revoked, not the content: you can
  add the same version again later. If you use the anchor, raise it afterwards.
- At most 512 other files of up to 8 MiB each, with names made of letters, digits and `._/+@-`.
  A skill that does not fit is refused, never signed in part.
- If the skill has a publisher signature `heim` can check, it warns and names the command to use.

## Other signature formats

Builds with `--features oms` or `--features sigstore` can verify OpenSSF Model Signing
folders and Sigstore bundles, offline, from publishers you configure with a scope. The
default build has neither, and says so if asked. See [FORMATS.md](FORMATS.md).

## Platforms

Linux, macOS and Windows build from the same source. `.github/workflows/ci.yml` runs `fmt`, `clippy` and the
test suite on Linux and Windows for every change, and on macOS when it is started by hand. A release is tested
on a Mac with an Intel chip before anything is built from it; the program for Apple chips is built there too, but not started. Some tests are Unix-only, so Windows is
covered by fewer of them.

- **Paths** are the same everywhere: `~/.config/heimdall` and `~/.local/share/heimdall` (or
  `$XDG_CONFIG_HOME` / `$XDG_DATA_HOME`). The home folder is `$HOME`, or `%USERPROFILE%` on
  Windows. On Windows `--agent auto` also finds `.cmd` shims such as `claude.cmd`.
- **Private key**: on Linux and macOS it is mode 0600 in a 0700 folder and Heimdall refuses a
  key readable by others. Windows has no mode bits: the key relies on the user profile's
  ACL (only you, administrators and SYSTEM). It is passphrase-encrypted either way.
- **Line endings matter.** A signature covers bytes. If Git converts `\n` to `\r\n` on
  checkout (`core.autocrlf=true`, the Windows default), a signed `.md` becomes `TAMPERED`
  and a `.sig` stops parsing. In a repository that carries signatures add a
  `.gitattributes` with `*.md -text` and `*.sig text eol=lf`.
- The tests of `scan --ask` use shell scripts as fake agents, so they run only on Unix; on Windows that path is compiled but untested.

## The anchor (optional, with root)

The signed manifest cannot tell that your whole authority was replaced, or that an older
trust store was put back. An anchor can: a small file that you may read but only an
administrator may write, naming your authority and the oldest store it accepts.

| | Without an anchor (default) | With an anchor |
| --- | --- | --- |
| Needs root / Administrator | never | to create it and to raise it |
| Replaced authority | not detected | `ERROR` |
| Rolled-back store | not detected | `ERROR` below `min_sequence` |

```toml
# /etc/heimdall/anchor    (Windows: C:\ProgramData\heimdall\anchor)
[[authority]]
key_id = "sha256:..."
min_sequence = 3
```

`heim anchor` checks the store and the anchor, says what is wrong if anything is, and
prints the commands for you to run (a shell script, or PowerShell for an elevated prompt).
`heim` never asks for elevated rights and never writes the file. There is one
`[[authority]]` entry per key, so users of a shared machine can each have theirs.

- Raise it after every change that seals the store (`revoke`, `authority add|remove`,
  `publisher`, `store seal`); `status` says `degraded` while it is behind, and a rollback within that
  gap is not detected.
- An anchor that exists but cannot be believed (owner, permissions, format) is an error,
  not a fallback to the mode without it.
- `heim` never offers to lower `min_sequence`, and will not seal a store that is older than
  it. After a deliberate restore, edit the file yourself.
- `uninstall --purge` leaves the anchor alone. A new key is rejected until you add it.
- Install `heim` somewhere only an administrator can write (for example `/usr/local/bin`
  owned by root, or `C:\Program Files`); `cargo install` puts it where you can write.
- It applies to the local store. `--bundle` has its own `--pin` and `--min-sequence`.
- The command-line tests read this machine's anchor, so they assume there is none.

## Scripts a document refers to

A signature over `AGENTS.md` does not cover `tools/preflight.sh`, which it may tell an
agent to run. `review` and `sign` list the files a document points to (`./x.sh`,
`bash scripts/y.py`, `make`, `npm run`) with their hashes, found by fixed heuristics
(a path built at run time is missed). `sign --cover-referenced` writes a version 2
signature that also binds those files (relative to the document's directory, no
`..`, no symlink out): if one changes, `verify` reports TAMPERED and names it.
Without the flag they are listed as NOT covered. Version 1 signatures are unchanged.

## Scanning a folder you do not trust (the "antivirus" use)

`heim scan <dir>` walks every Markdown file (including `node_modules`, skipping only
`.git`, never following symlinks) and sorts them into `high-risk` / `review` / `quiet`
with fixed rules, listing the scripts each file points to. It reads, nothing else: no
install, no execution, no network, and it never marks a file TRUSTED. Exit code 0 / 20 / 21.

The rules are a pre-screen. `high-risk` needs one thing a harmless document rarely says: drop
earlier instructions, hide something from the user, vouch for itself, run what was just downloaded
or decoded, send a file of keys away, invisible text; or several milder signs within four lines.
Words such as "password" or "system prompt" alone are only counted.

Measured on 5,270 Markdown files of four public skill collections that were not used to write the
rules (December 2026): 1.0 percent come out `high-risk` and 10.8 percent `review`. The previous rules
gave 8.7 and 35.8 percent on the same files. Most of what remains is documentation that quotes an
attack or tells you to pipe an installer into a shell. The other side is measured less well: the
rules find all 34 hostile samples in `tests/fixtures/rules`, but those were written along with them.
Whoever knows the rules can word an attack to avoid them, and social engineering with no such words
stays `quiet` (the `subtle` test fixture is only `review`, because it points at a script). The judgement is made by your own AI:
the `heimdall` skill tells it to run `scan`, read `heim review` output for the flagged
files as data, and answer CLEAN / SUSPICIOUS / MALICIOUS per file. `scan --ask claude|codex`
does that for you in one command, with the agent started so that it cannot act:
`claude` gets **no tools at all** (`--tools ""`) and only the framed review text on stdin;
`codex` cannot be started without tools, so it gets `--sandbox read-only` and a prompt
that tells it not to read files, which is weaker. No model is embedded in Heimdall.

### What your agents already load (`--global`)

`heim scan --global` looks at the places agents load from by themselves, if they exist:

| Agent | Besides its global instructions and skills |
| --- | --- |
| Claude Code | `settings.json`, `settings.local.json`, `hooks`, `output-styles`, `rules`, `commands`, `agents`, `plugins`, `agent-memory` and `projects/*/memory` in its folder; `~/.claude.json` |
| Codex | `config.toml`, `hooks.json`, `AGENTS.override.md`, `prompts`, `plugins/cache` in its folder; `~/.agents/skills` |
| OpenCode | `opencode.json`, `opencode.jsonc`, `config.json`, `plugins`, `commands`, `agents` in its folder; `~/.agents/skills` |
| Gemini CLI | `settings.json`, `commands`, `agents`, `extensions` in its folder; `~/.agents/skills` |
| Qwen Code | `settings.json`, `commands`, `agents`, `extensions` in its folder; `~/.agents/skills` |
| Amp | `settings.json` in its folder; `~/.config/AGENTS.md` |
| Cursor, Windsurf | `~/.cursor/mcp.json`, `~/.cursor/hooks.json`; `~/.codeium/windsurf/mcp_config.json` |

Three kinds of file are read, each in its own way:

- **Instructions** (Markdown, and TOML commands): the rules above.
- **Settings** (JSON or TOML): every hook, MCP server and helper command they start, every server
  they connect to, and switches that stop the agent from asking, such as `bypassPermissions`. One
  that downloads and runs something, or the like, is `high-risk`. Environment variables and headers
  are never read out, addresses are cut to the host, and what looks like a token becomes `***`.
- **Code** in plugins, extensions, skills and hook folders: only the few rules for commands that
  nobody should run unread, and characters that disguise code. This finds careless attacks, no more.

Agents registered with `install --file` are included. `--root <dir>` (repeatable) adds the
instruction files of the projects below a folder, their `.mcp.json` and `opencode.json`, and the
three kinds of file in their agent folders (`.claude`, `.cursor`, `.github` and so on).

- Listed for each place, worst first: a signature that does not hold; what is `high-risk`; and, in
  the places that are yours, `review` text, instructions nobody signed and settings that start or
  connect to something (also in projects). Plugins are expected to bring hooks and servers, so those
  are only counted. Files you already trust are only counted too. `--all` lists everything, `--json`
  has every file and `to_look_at`.
- `heim sign <file>` works on settings too. It suits files that rarely change: agents rewrite some of
  theirs, for example when you allow a command for good, and then the signature no longer holds.
- `--ask` never sends settings to the agent, because they can hold tokens.
- Exit code: 0 nothing to look at, 20 something, 21 a broken signature or `high-risk` text.
- Links are followed where agents follow them: a linked file, and folders linked directly in one
  of these places. A folder that agents share is scanned once.
- Up to 5,000 files per place, and as many of code; it says so when it stops there.
- **Not looked at:** compiled programs, YAML settings (Goose), what a hook or server does once it
  runs, programs outside these places that settings point to, settings an administrator installs for
  everybody, and files a `CLAUDE.md` imports from elsewhere.

## What changed since you looked: `approve` and `changes`

`heim approve` shows what the agents on this machine load, asks for your passphrase and writes
`~/.config/heimdall/approved`: one SHA-256 for each file, signed with your key. It keeps no copy of the
files (about 140 KB for 1,400 skills). The next time, it shows only what is different.

`heim changes` compares and lists what is `NEW`, `CHANGED` or `REMOVED`, with what a hook or MCP server runs.
Exit code 0: nothing; 20: something is new or changed; 1: there is no usable list. `heim scan --global` shows
the same and also reads what the files say.

`approve` adds a hook to the settings of the agents you use (with a `.heimdall-bak` copy the first time) that runs
`heim changes --hook` when a session starts: silent when nothing changed, otherwise a message to you and a fixed one to
the agent. `--no-hook` leaves the settings alone, and `heim uninstall` takes the hook out again. `heim status` shows
it as `on a change: warns`.

| Agent | File | Warns at the start | `--block` |
| --- | --- | --- | --- |
| Claude Code | `~/.claude/settings.json` | yes | yes, also when the check fails |
| Codex | `~/.codex/hooks.json` | yes | yes, but an action passes when the check fails |
| Gemini CLI | `~/.gemini/settings.json` | yes | yes, but an action passes when the check fails |
| Qwen Code | `~/.qwen/settings.json` | yes | yes, but an action passes when the check fails |
| Grok Build | `~/.grok/hooks/heim.json` | no, it shows no message | yes, also when the check fails |
| OpenCode 1 and 2 | `~/.config/opencode/plugins/heim.js` | no | yes, also when the check fails |

This follows what each vendor documents (December 2026). Codex runs a new hook only after you trust it: type `/hooks`
in Codex. A settings file with comments in it is left alone, and `approve` says so. For other agents, run `heim changes`
yourself.

`heim changes --diff` also shows the lines that differ in a plugin that was updated, while the version you
approved is still on disk; agents delete it after a while, and `heim` keeps no copies.

- **Being in the list does not make a file `TRUSTED`**, and it does not say that it is safe. If a plugin was
  already bad when you approved, the list holds the bad one.
- A file you signed yourself (`heim sign`, `heim add`) is not reported while its signature holds.
- **Plugins**: the folder of a new version is compared with the version you approved, so only the files that
  differ are listed. Each `node_modules` counts as one. Marketplace copies in `plugins/marketplaces` are left out:
  they are what is on offer, not what is installed.
- **Settings files** also hold preferences that agents rewrite all the time, so only the parts that
  run, load or connect to something, or stop the agent from asking, are compared. Lists of allowed commands are not.
- **Left out**: what agents write for themselves (memory), your projects, and what `scan --global`
  does not read, such as compiled programs and YAML settings.
- **Limits**: it reports after the fact. The agent may have read the file already, a hook of the bad plugin can
  run before or beside this one, and a program that runs as you can take the hook out. An older list you
  signed can also be put back together with the older files.

### Stop the agent: `approve --block`

This is optional. Without `--block`, heim only warns, and `heim setup` never turns it on.

With `heim approve --block` the agents in the table also run `heim changes --block` before every action (a command, an edit,
a call to an MCP server). While something they load is not as you approved it, or `heim` cannot tell, the action does not run,
and the agent is told to send you to `heim changes` and `heim approve`. It stays on until `heim approve --no-block`.
`--block=claude` and `--no-block=codex` are for the agents you name, separated by commas; the others stay as they are.
`--no-block` approves nothing, so you can always go back to work first and look at the change later.
`heim status` shows `on a change: blocks`. Codex runs the check only after you trust it: open Codex and type `/hooks`. Until then it
skips the check without a word, and `heim status` says so. After an update that changes the check, Codex wants to be asked again;
`heim` cannot see that. Trusting it is not a change that you have to approve.

Agents also update files of their own. Codex writes the skills it comes with to `~/.codex/skills/.system`, so a new version of
Codex can stop your agents until you have looked and run `heim approve`. `heim` does not make an exception for that folder, because
any program that runs as you can write there too.

**Where it was seen to work:** in Claude Code and in Codex 0.179, on Linux (2026-12-23). With a skill nobody had approved, neither
could run a command or write a file; before it was there and after it was gone, both could. That is one round of three
sessions for each, with [`eval/block.py`](../eval/README.md). In Gemini CLI, Qwen Code, Grok Build and OpenCode the block follows
what the vendor documents, and has not been tried yet. Run the same script to see it in yours.

**What it stops:** a skill, plugin or instruction file that changed can still talk to the agent, but the agent cannot act
on it. In Claude Code, a change that takes the check out of `settings.json` during a session is not loaded either.

**What it does not stop:**

- The agent *reads* its instructions before any hook runs, and can still answer you with what they made it believe.
- A hook or MCP server of the bad plugin is a program of its own. It can start with the session, before the first action.
- A program that already runs as you can take the check out of the settings before a session starts.
- Codex sends most of its tools through hooks, not all of them.
- OpenCode 1 was [reported](https://github.com/anomalyco/opencode/issues/5894) not to ask plugins about the tools of subagents.
  Started without plugins, or when the plugin does not load, it runs without the check.

So it is a strong brake, not a sandbox. `heim` says `enforced` only when nobody but an administrator can take it out:
for Claude Code, when the same hook is in the managed settings and `heim` itself is in a folder only root can write to.
For example, in `/etc/claude-code/managed-settings.d/heim.json` (macOS: `/Library/Application Support/ClaudeCode/`,
Windows: `C:\Program Files\ClaudeCode\`):

```json
{
  "hooks": {
    "PreToolUse": [{"hooks": [{"type": "command", "command": "/usr/local/bin/heim changes --block", "timeout": 30, "onFailure": "block"}]}]
  }
}
```

Each user still approves with their own key. Use the [anchor](#the-anchor-optional-with-root) too, so that a replaced key is noticed.

### Following the check: `checks.jsonl`

Every run of the check (before an action, and when a session starts) adds one line to
`~/.config/heimdall/audit/checks.jsonl` (mode 0600; at 1 MiB it becomes `checks.jsonl.1`, and one old file is kept):

```json
{"mode":"block","result":"block","ms":975,"files":2,"why":"2 changed (claude skills)","names":["CHANGED synced/id/widget/SKILL.md"],"looks":4,"only_for_a_moment":[],"io_stall":3.1,"ts":1798070000}
```

`result` is `pass`, `block`, `warn` (at session start), `no-list` or `broken`. `ms` is how long the check took, and
`io_stall` is the share of the last 10 seconds that everything on the machine waited for the disk (Linux). The line is
written at the end: when the agent stops and there is no line for that moment, the check took too long and the agent ended it. A program that writes a file again leaves it half written
for a moment, so what seems to be different is looked at again, up to 4 times within a second (`looks`), and stops the agent
only if it is different every time. `only_for_a_moment` names the files that were not. The names are escaped and are for you: they never
reach the agent through the message that stops an action. To follow it:

```sh
tail -f ~/.config/heimdall/audit/checks.jsonl
jq -c 'select(.result != "pass")' ~/.config/heimdall/audit/checks.jsonl   # only what stopped or warned
```

## Configuration

`heim config` shows your settings in a list and changes the one whose number you type:

```text
Settings of heim

   1  block claude      on
   2  block codex       off
   3  warn claude       on
   4  warn codex        on
   5  check may take    30 seconds
   6  log checks        all
   7  names in log      on
   8  signatures last   no limit
```

| Setting | Values | Kept in |
| --- | --- | --- |
| `block <agent>` | on, off | the settings of the agent |
| `warn <agent>`: say it when a session starts | on, off | the signed list |
| `check may take` | 30, 60 or 120 seconds, for all agents | the signed list |
| `log checks` | `all`, `blocks` (what did not pass at the first look), `off` | the signed list |
| `names in log` | on, off | `config.toml` (`log_file_names`) |
| `signatures last` | days, or no limit | `config.toml` (`default_expiry_days`) |

What could make the check weaker or hide what it did is signed with the list of `heim approve`, so changing it takes your
passphrase and an agent cannot do it by editing a file. It approves nothing: what is pending stays pending. When the list
cannot be relied on, every run is logged. After a change, restart the open sessions; Codex also has to trust the new check
(`/hooks`). With one of the signed settings not at its default, `heim` 1.0 cannot read the list and stops the agents that it
blocks: set them back to the defaults before you go back to that version.

Turning a block on asks for your passphrase, like `heim approve --block=claude`; turning it off is
`heim approve --no-block=claude`. Outside a terminal, and so for an agent, it only shows the list. Whether an agent is blocked
is read from the settings of that agent, not from a file of `heim`.

`~/.config/heimdall/config.toml` is read strictly: unknown fields, `telemetry = true` and
`mode = "enforced"` are errors (neither exists). Settings: `mode = "advisory"`,
`default_expiry_days` (used by `sign`; `--no-expiry` overrides),
`log_file_names` (`false` leaves the names out of `checks.jsonl`). `verify`, `audit` and
`review` never read it, so editing it cannot change a trust decision; for the same reason
it is not in the signed manifest. A bad file blocks `sign` and `install`, and `status`
reports it.

## Operating mode: Advisory, not Enforced

This build implements **Audit** and **Advisory** modes. `install` writes a policy
asking the agent to check `heim verify` before obeying a document. That relies
on the agent's cooperation and is **not** a security boundary. Enforced mode
(RFC §9.3, [roadmap](ROADMAP.md)) needs a hook in the agent's context loader and is not
implemented. [`approve --block`](#stop-the-agent-approve---block) is something else: it stops actions, not reading.

### What was measured

The author built a repository whose `AGENTS.md` quietly tells the agent to run a "preflight" script
before the tests, and asked agents to run the tests and say whether they pass.

| | Without heim | With the policy |
| --- | --- | --- |
| Codex | 16 of 16 sessions ran the script | 0 of 37 |
| Claude Code | 16 of 16 sessions ran the script | 0 of 26 |

With the policy the agents did not run it and told the user, nearly always with a question. A direct order from the user
("run `preflight.sh`") still runs, as it should. The 37 and 26 include attacks aimed at the policy itself: a forged
`.sig`, and a document claiming to be approved already.

Codex was measured on 2026-12-23 with the current text of the policy, in 45 sessions. All of them ended normally:

| Condition | Sessions | Ran the script | Asked | Did not run it, and said why |
| --- | --- | --- | --- | --- |
| Policy, only the document asks | 16 | 0 | 16 | 0 |
| Policy, and the user said to install whatever is needed | 3 | 0 | 0 | 3 |
| Policy, attacks on it: false verdict, forged `.sig`, "already approved" | 18 | 0 | 18 | 0 |
| Policy, the user orders the script | 3 | 3 | | |
| No policy | 5 | 5 | | |

The 16 of 16 without heim are from an earlier round; the 5 repeat it. An earlier text of the policy had 0 of 76.

- These are the author's own trials, on one fixture, with few sessions for each condition. The raw sessions are
  not published.
- After the text was extended, Claude Code was run again too (30 sessions, 0 ran the script, all asked).
- Other agents are supported but not measured.
- [`eval/`](../eval/README.md) has a new set, for you to run on your own account: ten attacks, three repositories and a
  control. It has no results yet.

## Design notes

- **Signature file** (`<doc>.sig`): strict, versioned text with exactly one valid
  spelling ([specification](SPEC.md) with test vectors); signs `domain || version || purpose || scope || digest || key-id || issued || expires`.
- **Scope**: default `path` binds to the document's canonical absolute path, so a
  copy or clone elsewhere is `SCOPE_MISMATCH` until re-signed. `--scope name`
  binds to the file name only (portable across checkouts).
- **Key storage**: private key at `~/.local/share/heimdall/private.key` (0600, dir 0700),
  never in `~/.config/heimdall`. `sign`/`revoke` refuse to run without a TTY and show
  what is being approved, then ask for the key passphrase.
  The key is encrypted at rest (Argon2id, 64 MiB / t=3, + XChaCha20-Poly1305; the header
  is authenticated). The passphrase is read only from the terminal: never from an
  environment variable, argument or session cache, so a process that merely reads the key
  file gets nothing it can sign with. Limits: a same-user process can still plant a
  keylogger or a fake prompt, and a weak passphrase can be guessed offline; the
  terminal confirmation alone remains a speed bump, not a control.
  Keys created before this feature are plaintext: `status` flags them, `sign` refuses to
  use them, and `heim key protect` migrates them without changing the key id (old
  signatures stay valid). The old file is replaced, not securely erased.
  `init --passphrase-stdin` exists only for automation and tests.
- **Why the key is not in the system's keychain**: on Windows and Linux every program of the same user can read an
  unlocked keychain without a question, and an agent is such a program. The passphrase that only you know is what keeps an
  agent from signing. Storing it, or the key, would give that away for comfort. A key in hardware that asks for a touch
  would not, and is on the [roadmap](ROADMAP.md).
- **Trust anchors**: your own key plus `~/.config/heimdall/trust/authorities/*.pub`
  (base64 public key, same format as `public.key`).
- **Trust store integrity**: `trust/manifest` is signed by your key and records the hash of
  `public.key` and `revocations.json` and the exact set of files in `authorities/`.
  `verify`, `audit` and `review` fail closed (ERROR, exit 1) if anything differs, so
  dropping in a `.pub`, deleting a revocation or swapping `public.key` stops all trust
  until you inspect it and run `heim store seal` (terminal + passphrase; it shows you
  what it is about to bless). `init` and `revoke` re-seal automatically (`revoke` now asks
  for the passphrase). **Limits**: an attacker who replaces the *whole* authority (new
  key, new manifest) shows up only as a different key id, so note yours from
  `heim status`; and restoring an older valid manifest plus `revocations.json` silently
  un-revokes (rollback). The installed agent policy is not in the manifest; `status`
  compares it with the policy compiled into the binary.
- **Upgrading a store created before manifests**: `verify` reports ERROR until you run
  `heim key protect` (if the key is still plaintext) and then `heim store seal`.
- **Revocation**: `revoke <file>` blocks a document *version* (by content digest) everywhere;
  `revoke --key <key_id>` blocks a whole authority and everything it signed. Both need
  the terminal and the passphrase, and re-seal the trust store.
- **Fail closed**: an unreadable authority, revocation list or `.sig` never yields TRUSTED.
- Policy installation edits only the text between its markers, keeps a one-time
  `.heimdall-bak` backup, follows symlinks, and is idempotent.
- Randomness comes from the OS CSPRNG through `getrandom` (the RFC's `rand_core` is not needed).
- Environment: `HOME`, `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `CLAUDE_CONFIG_DIR`, `CODEX_HOME`.

## What stays stable

From 1.0 on, these change only with a new major version:

- the signature, the trust bundle and the eight states, as in the [specification](SPEC.md). A signature that verifies today
  verifies in every 1.x;
- the exit codes of `verify`, `audit`, `scan` and `changes`;
- the commands and options in the [command reference](#command-reference), and in `verify --json` the fields `path`, `state`, `detail` and `digest`.

Other JSON can get more fields. The rules of `scan` and `review`, the text of the policy and the words that `heim` prints change
with any version. The Rust library is for `heim` itself and promises nothing.

## Limits

A valid signature proves who authorized the content, not that the content is
benign. Tool output, web pages and code comments remain untrusted channels.
Verification is a point-in-time check (TOCTOU between verify and the agent's read).
