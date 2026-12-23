# Verifying in CI and on other machines

`heim verify` and `heim audit` normally read your local trust store. A CI runner has
none, and must never hold your private key. A **trust bundle** is the public half of the
store, exported once and committed or shipped with the repository:

```text
.heimdall/trust/
  public.key          the signing authority's public key
  authorities/*.pub   other authorities (teammates), if any
  authorities/*.publisher, sigstore.root   signers in other formats, if any
  revocations.json    what has been revoked
  manifest            all of the above, signed by the authority
```

It holds no secret: no private key, no passphrase, nothing that can sign.

## 1. Export (on the machine that owns the key)

```sh
heim bundle export .heimdall       # needs no passphrase
git add .heimdall && git commit -m "heimdall: trust bundle"
```

The command prints the **key id** and **sequence** to use below. `heim bundle info
.heimdall` prints them again later.

## 2. Verify (in CI)

```sh
heim audit . --bundle .heimdall --pin sha256:<key id> --min-sequence <sequence>
heim verify CLAUDE.md --bundle .heimdall --pin sha256:<key id>
```

No `HOME`, no local store and no private key are needed. The exit codes are those of
`verify` (0 trusted, 10 unsigned, 11 tampered, 12 unknown signer, 13 revoked, 14 expired,
15 scope mismatch); a bundle that fails its checks exits 1 with the reason, never with a
verdict. `audit` fails if any instruction file (`CLAUDE.md`, `AGENTS.md`, `SKILL.md`, ...)
under the directory is not TRUSTED.

### The pin is the whole point

The bundle is consistent by itself, so **anyone who can change the repository can replace
the entire bundle with their own** (their key, their signatures, their documents) and a
check against the bundle alone would pass. The `--pin` is what stops that: the bundle must
be signed by exactly that key. That is why `--bundle` refuses to run without `--pin`.

Keep the pin where a change to the repository cannot also change it:

- a **repository or organization variable** (`vars.HEIMDALL_PIN` on GitHub, a protected CI
  variable on GitLab), not a file in the repository;
- if it must live in a workflow file, protect that file (`CODEOWNERS` + required review on
  `.github/workflows/` and `.heimdall/`), because on a same-repository branch the change can
  edit the workflow too.

### Keeping it fresh

A bundle is a snapshot. A document revoked after the export is still TRUSTED to a CI that
holds the old bundle. So:

- run `heim bundle export .heimdall` again after every `revoke`, `authority add|remove`,
  `publisher` change or `store seal`, and commit it;
- raise `--min-sequence` to the new sequence (also from a CI variable): a runner given an
  older bundle then fails instead of trusting stale data.

## GitHub Actions

```yaml
name: heimdall
on: [push, pull_request]
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: BrunoAwdd/heimdall@<commit>   # the full id of a commit you looked at
        with:
          pin: ${{ vars.HEIMDALL_PIN }}
          min-sequence: ${{ vars.HEIMDALL_MIN_SEQUENCE }}
```

| Input | Default | |
| --- | --- | --- |
| `pin` | required | key id that must have signed the bundle |
| `min-sequence` | none | refuse an older bundle |
| `bundle` | `.heimdall` | folder of `heim bundle export` |
| `path` | `.` | folder to check |
| `format` | `native` | `native`, `oms`, `sigstore`, separated by commas |

The step builds `heim` from that commit, which takes a few minutes, so it needs a runner with Rust; those of GitHub have
it. It never takes the program from the repository it checks. An empty pin fails the step: GitHub may not pass
variables to a pull request from a fork.

If your repository carries signatures, add a `.gitattributes` so Git does not rewrite line
endings (a signature covers bytes; a converted file is TAMPERED):

```text
*.md  -text
*.sig text eol=lf
```

### Skills signed with other tools

Install with `--features sigstore` and name the formats to accept. The publishers and the
Sigstore root come from the bundle, so the runner needs no other setup:

```sh
heim audit . --format native,oms --bundle .heimdall --pin "$HEIMDALL_PIN"
```

The Sigstore root in the bundle goes stale too: import a new one and export again before
its limit, or verification fails. See [FORMATS.md](FORMATS.md).

## GitLab CI

```yaml
heimdall:
  image: rust:latest
  script:
    - cargo install --locked --git https://github.com/BrunoAwdd/heimdall
    - heim audit . --bundle .heimdall --pin "$HEIMDALL_PIN" --min-sequence "$HEIMDALL_MIN_SEQUENCE"
```

(Set `HEIMDALL_PIN` as a protected variable; it is public information, but it must not be editable by a merge request.)

## pre-commit hook

```sh
#!/bin/sh
# .git/hooks/pre-commit: stop committing instruction files that are not TRUSTED.
exec heim audit . --bundle .heimdall --pin "$(cat ~/.config/heimdall-pin)"
```

A hook lives in the developer's clone, so it protects against mistakes, not against the
developer: CI is the check that cannot be skipped.

## What this does not do

- It decides **trust**, not **safety**: a TRUSTED document is one a person you chose signed,
  unchanged. Use `heim scan` to triage documents nobody has signed.
- Whoever holds the pin and the bundle trusts that authority. A stolen private key is
  handled by revoking it (`heim revoke --key`) and exporting again.
- The bundle does not shrink with time: there is no expiry of the bundle itself, only the
  `--min-sequence` you set.
