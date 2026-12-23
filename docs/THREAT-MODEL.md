# Threat model (v0.1/v0.2)

| Threat | Status |
| --- | --- |
| Unauthorized document in repo/dependency | Detected: UNSIGNED |
| Edit of a signed document | Detected: TAMPERED (SHA-256 digest + Ed25519) |
| Forged signature / forged claimed key id | Detected: TAMPERED (strict verification) |
| Signature copied to another document | Detected: TAMPERED, or SCOPE_MISMATCH if content is identical |
| Signed document moved/cloned elsewhere | SCOPE_MISMATCH (default `path` scope) |
| Compromised authority | Mitigated by revocation (key or document version) |
| Edit of `.sig` fields (scope, expiry) | Detected: all fields are signed |
| Agent invoking `sign`/`revoke` | Mitigated: TTY required + policy forbids it. Not a boundary. |
| Same-user process reading `private.key` | Mitigated: encrypted at rest (Argon2id + XChaCha20-Poly1305, passphrase from the terminal only). Residual: offline guessing of a weak passphrase, keyloggers/fake prompts, plaintext copies left from before `key protect` |
| Same-user process editing `public.key`, `authorities/` or `revocations.json` (adding a `.pub`, dropping a revocation, swapping `public.key`) | Mitigated once the store is sealed: the signed manifest no longer matches, so `verify` fails closed (ERROR). Re-sealing needs the key passphrase |
| Same-user process replacing the *whole* authority (new keypair, new manifest) | Without an anchor: **not mitigated**, it only shows as a different `key_id`. With the root-owned anchor (`heim anchor`): `ERROR` |
| Same-user process restoring an older manifest + `revocations.json` (rollback, un-revoking) | Without an anchor: **not mitigated**, no monotonic counter is possible in user-writable storage. With the anchor: `ERROR` below its `min_sequence`; a rollback to a version at or above it (seals made since the anchor was last raised) is **not** detected |
| Anchor edited, replaced or made writable | `ERROR`, never a fallback to no anchor: owner and permissions are checked (Unix: every folder up to `/`; Windows: the file and its folder, for Administrators, SYSTEM and TrustedInstaller only) |
| Anchor bypassed through the program | **Not mitigated**: whoever can replace `heim`, put another one earlier on `PATH`, or change what the agent is told to run skips the anchor. `heim anchor` warns when its own binary is user-writable |
| Attacker with root or Administrator, including `sudo` without a password or a silently elevating account | **Not mitigated**: they can rewrite the anchor. UAC is not a strong security boundary; a standard Windows account is better protected |
| Same-user process editing the global policy block | Not covered by the manifest; `status` reports a modified block, advisory only |
| Script referenced by a signed document is edited | Mitigated only if signed with `--cover-referenced` (then TAMPERED). Otherwise **not covered**; `review`/`sign` list the files. Heuristic detection can miss a path built at run time; verification is a point in time (TOCTOU) |
| Windows: private key not protected by mode bits | The file inherits the user profile's ACL (user, administrators, SYSTEM); Heimdall does not check or tighten it. Another administrator or SYSTEM process can read the (passphrase-encrypted) key. Same exposure as any file in the profile |
| Git line-ending conversion on a signed file | Turns the file into `TAMPERED` (fail closed, never a false TRUSTED); fixed with `.gitattributes` ([CI.md](CI.md)) |
| Trust bundle replaced whole by someone who can change the repository | Caught only by `--pin` (mandatory): the bundle must be signed by exactly the pinned key. The pin must live outside what a change can edit (repository variable, protected workflow). Without that, the bundle proves nothing |
| Stale bundle (a later revocation or authority removal not in it) | Not detected by the bundle itself. `--min-sequence` makes CI fail on an older bundle; the operator must export again after each revoke / authority change |
| Bundle files edited or removed after export | The signed manifest no longer matches: exit 1 with the reason, never a verdict |
| Valid OMS or Sigstore signature from somebody you did not configure | `UNKNOWN_SIGNER`: cryptographic validity alone never gives `TRUSTED` |
| Configured publisher signing outside its scope | `SCOPE_MISMATCH` |
| File added to, removed from or changed in a folder signed with OMS | `TAMPERED`, including symbolic links, `.github` and paths the signer chose to ignore. Exempt, and named in the report: top-level `.git`, `.gitignore`, `.gitattributes` |
| `.publisher` file or Sigstore root edited, added or removed by hand | Same as any authority: the manifest no longer matches, `ERROR` |
| Private CA of a publisher issues a certificate to an attacker | **Not mitigated** beyond the scope you gave it: `--ca` trusts everything it issues. No CRL or OCSP; revoke the key or the CA with `heim revoke --key` |
| Sigstore root withdrawn or rotated after you imported it | Bounded, not detected: verification stops when the import is older than its limit (90 days by default) |
| Sigstore root file that was already bad or old when imported | **Not mitigated**: the import shows its SHA-256, the operator must get it from a client that checks it |
| Older version, correctly signed by a publisher, put back | Installed with `heim add`: `SCOPE_MISMATCH`, only the confirmed version is trusted. With a wider scope you gave: **not detected**, still `TRUSTED` until you revoke one of its files |
| Publisher's repository taken over, without its signing key | `heim add` and `update` refuse: nothing the key did not sign is installed. An older signed version can be offered; `update` warns if you had it before, a first `add` cannot tell |
| Publisher's signing key stolen, or a malicious publisher | **Not mitigated**: the signature is valid. Each version still needs your confirmation, with the changed files and the scan in front of you |
| Wrong key in the built-in catalog | **Not mitigated** beyond review of each entry and the key shown when you first add from that publisher |
| Hostile repository attacking the download (paths, links, hooks, filters, size) | No checkout is made; unsafe paths, links and submodules are refused, and size and file count are limited. A flaw in `git` itself remains |
| Malicious skill that nobody signed, installed with `heim add <address>` | **Up to you.** The scan and the list of files that can run are hints; the scan misses plain social engineering. Your signature then makes it `TRUSTED` |
| Older version of a skill you signed yourself, put back with its signature | `REVOKED`: `update` and `remove` revoke the signatures they replace. Restoring the trust store as well, from before that, is only noticed with the anchor |
| Hook or MCP server added to an agent's settings | Detected after `heim approve`: `heim changes`, and the agent when a session starts, by which time the hook may already have run. Without a list, only shown by `heim scan --global` |
| Plugin or skill replaced by a malicious version, by its author or by whoever took it over | Detected after `heim approve`, whatever the new text says. The agent may already have read it. With `approve --block` it cannot act on it; the plugin's own hooks and servers still can |
| Malicious code inside a plugin or skill from the start | **Mostly not detected**: the scan knows a few unmistakable commands, and `heim approve` records what is there, good or bad. In a skill you or a publisher signed, code that changes later is `TAMPERED` |
| List of approved files edited, forged or deleted | Edited or forged: it does not match your key, exit 1 and a warning when a session starts. Deleted: the hook says so. An older list put back together with the older files: **not detected** |
| Same-user process taking the session hook out of `settings.json` | **Not announced** in the session; `heim changes`, when you run it, shows the settings as `CHANGED`. With `approve --block`, Claude Code does not load such a change in a running session. In the managed settings of an administrator the user cannot take it out |
| Check before an action fails, crashes or takes too long | Claude Code, Grok Build and OpenCode stop the action. In Codex, Gemini CLI and Qwen Code it **passes** |
| File added to a skill you signed yourself | `UNSIGNED` when verified; `heim list` reports the folder as `TAMPERED`. `heim verify SKILL.md` stays `TRUSTED` |
| Agent running `heim add` by itself | Needs a terminal and the passphrase, like `sign`. `--plan` is allowed and changes nothing |
| `heim.lock` edited | Cannot raise trust. `update` and `remove` touch only folders that are unmodified copies of a signed version heim installed |
| Flaw in the optional verification libraries | Only builds with those features, and only commands that name the format |
| `adapters/<name>.toml` records edited or planted | Cannot raise trust: a record only decides where the policy block is written or removed (custom entries need absolute paths and valid names; bad records are ignored). Not covered by the manifest |
| Agent not supported, or does not read the installed file | Not covered: `install --file` can point at any markdown file, but nothing checks that the agent loads it. Advisory only |
| `config.toml` edited | Cannot raise trust: `verify` does not read it, nothing in it grants trust, and unknown keys are errors |
| Hostile file names or `status` text reaching an agent | File names are escaped and truncated in `review`, `scan --ask` prompts and store errors; `status` problems are fixed sentences |
| `scan --ask` agent steered by a hostile document | `claude` runs with no tools (it can only write a wrong verdict); `codex` runs in a read-only sandbox (weaker). A wrong verdict is advice and never a trust state |
| Model ignores the advisory policy | **Not mitigated** by the policy. `approve --block` does not depend on the model, but only looks at what changed |
| Prompt injection inside a signed document | Not addressed by design |
| Time-of-check/time-of-use between verify and agent read | **Not mitigated** |
| Clock manipulation (expiry) | Not mitigated; expiry trusts the local clock |
| Hostile document manipulating the agent that reviews it (`heim review`) | Reduced, not eliminated: framed/escaped data, digest-bound delimiters, no document text in findings; the reviewing agent can still be fooled |
| Agent reads the raw file instead of using `review` | **Not mitigated** (advisory) |
| Clean `review` mistaken for safety | Mitigated by wording only; a review never changes trust state |
