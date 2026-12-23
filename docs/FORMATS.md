# Signatures made by other tools

Heimdall has its own signature format and uses it by default. It can also verify two others,
so you can check a skill its vendor already signed instead of signing a copy yourself:

- **OpenSSF Model Signing (OMS) v1.0**: one signature over a whole skill or plugin folder.
- **Sigstore bundles**: one signature over one file, tied to an identity such as a CI
  workflow or an email address.

Heimdall only **verifies** these formats. It does not create them.

Both are off unless you ask twice: the program must be built with them, and you must name
the format on the command line. A build without them has no extra dependencies.

```sh
cargo install --locked --features sigstore --git https://github.com/BrunoAwdd/heimdall
```

| Feature | Adds | Extra code |
| --- | --- | --- |
| `oms` | `--format oms` with a public key or a private CA | `rustls-webpki`, `aws-lc-rs` (needs a C compiler), `x509-cert` |
| `sigstore` | everything in `oms`, `--format sigstore`, and OMS folders signed with a Sigstore identity | also `sigstore-verify`, without its HTTP and update features |

## A valid signature is not enough

Three separate questions, and Heimdall answers only the first two:

1. **Who signed this?** The cryptography answers that.
2. **May they instruct my agent, here?** Only you can answer that, by adding the signer as a
   **publisher** with a **scope**. Until you do, a perfectly valid signature is
   `UNKNOWN_SIGNER`.
3. **Is the content safe?** No signature answers that. Use `heim review` or `heim scan`.

```sh
heim publisher add acme --key acme.pub --scope name:pdf-tools
heim publisher add nvidia --ca nvidia-ca.pem --scope under:$HOME/skills/nvidia
heim publisher add ci --scope name:AGENTS.md \
  --identity https://github.com/acme/rules/.github/workflows/sign.yml@refs/heads/main \
  --issuer https://token.actions.githubusercontent.com
heim publisher list
heim publisher remove acme
```

Adding and removing need your terminal and passphrase, like every change to the trust store.
Publishers are stored in `trust/authorities/<name>.publisher`: the signed manifest covers
them, so editing one by hand stops all verification, and the [anchor](REFERENCE.md#the-anchor-optional-with-root)
protects them too.

| Scope | Accepts signatures for |
| --- | --- |
| `name:<name>` | a folder or file with exactly this name. For OMS the signer must also have signed it under this name |
| `under:<folder>` | anything inside this folder on this machine |
| `content:sha256:<digest>` | one exact version, anywhere. `heim add` uses this; the digest is in `heim verify --json` |
| `any` | anything, anywhere |

- `--ca` trusts **every** signing certificate that CA issues, now or later. Prefer `--key`
  or a narrow scope when the CA is not dedicated to signing skills.
- `--identity` and `--issuer` are compared exactly. There are no patterns.
- Get the key, the CA or the identity from the publisher's site or documentation, never from
  the folder you are about to check.

## Verifying

```sh
heim verify ./pdf-tools --format oms            # the folder, not a file inside it
heim verify ./AGENTS.md --format sigstore
heim verify ./model --format oms --signature ./elsewhere/model.sig
heim audit . --format native,oms,sigstore       # accept any of the three
```

The format is never guessed. Without `--format`, only native `.sig` files count, except in
skills you installed with [`heim add`](REFERENCE.md#installing-skills). The signature is looked for here, and finding more than one is an `ERROR` until you
choose with `--signature`:

| Format | Next to the content |
| --- | --- |
| `oms`, folder | `skill.oms.sig`, `plugin.oms.sig` or `model.sig` inside it |
| `oms`, file | `<file>.oms.sig` |
| `sigstore` | `<file>.sigstore.json` or `<file>.sigstore` |

States and exit codes are the ones you know:

| State | When |
| --- | --- |
| `TRUSTED` (0) | a configured publisher signed exactly this content, and the scope allows it |
| `ERROR` (1) | malformed, incomplete or unsupported evidence, no usable Sigstore root, or the build lacks the format |
| `UNSIGNED` (10) | no signature in this format |
| `TAMPERED` (11) | the content or the signature changed, or the folder has a missing or an extra file |
| `UNKNOWN_SIGNER` (12) | the signer is not a configured publisher |
| `REVOKED` (13) | you revoked the key, its CA or a covered file |
| `EXPIRED` (14) | a certificate under a configured CA is outside its validity (OMS with a private CA) |
| `SCOPE_MISMATCH` (15) | the publisher may not sign for this name or place |

With `--json` the report also has `format`, `publisher` (your name for it) and `signer` (what
the certificate says). Native reports do not change.

`audit` verifies each OMS folder as a whole and still lists every instruction document
outside them, so accepting more formats never hides an unsigned one.

### In CI

Publishers travel in the trust bundle, so `--bundle` and `--pin` work with every format.
Use `name:` scopes: an `under:` path from your machine does not exist on the runner. Signed
folders need Git to leave their bytes alone, for example `skills/** -text` in
`.gitattributes`. See [CI.md](CI.md).

### Revoking

- `heim revoke --key <key id>` blocks a key or a CA. The id is in `heim publisher list` and in
  the report of `heim verify --json`. For a private CA the report has the signer's own key, so
  you can block one signer and keep the CA.
- `heim revoke <file>` blocks that exact content: the file itself, and every OMS folder that
  contains it.
- `heim publisher remove <name>` stops trusting a publisher altogether.

Certificate revocation lists and OCSP are **not** consulted: that needs a network.

## What is supported in OMS

| | Supported | Rejected with `ERROR` |
| --- | --- | --- |
| Bundle | Sigstore bundle v0.3 with one DSSE signature | other versions, several signatures, unknown fields |
| Statement | in-toto v1, predicate `https://model_signing/signature/v1.0` | the older `Digests/v0.1` and others |
| File list | one SHA-256 per file (`files`) | shards, BLAKE, a signer that followed symbolic links |
| Public key | ECDSA P-256, P-384, P-521, with a key hint | other keys; bundles without a hint |
| Private CA | the same curves for the signer; the CA may also use RSA | certificates not meant for signing, a CA that may not issue |
| Sigstore identity | with the `sigstore` feature | without it |

The folder must hold exactly what was signed. A few choices are stricter or different from the
reference tool:

- **`.github` must be signed.** The specification leaves it out, but agents read instructions
  there.
- `.git`, `.gitignore` and `.gitattributes` at the top may be unsigned if the signer declared
  them ignored. The report says so. Any other path the signer ignored is `TAMPERED` if it is
  there.
- **Symbolic links are never accepted**, even to a file with the right content.
- A signed skill inside a signed plugin is accepted if the inner folder is `TRUSTED` by
  itself. The reference tool rejects the plugin.
- A native `.sig` added to a signed folder is an extra file, so the folder becomes
  `TAMPERED`.
- With a key or a private CA, a transparency log entry or a timestamp in the bundle is
  ignored, and certificates must be valid **now**. A bundle stops verifying when its
  certificate expires.

With a `name:`, `under:` or `any` scope, an older version of a skill, correctly signed, still
verifies: Heimdall cannot know there is a newer one. Revoke the old one if it matters, or use
`heim add`, which trusts one exact version.

## What is supported in Sigstore

Bundles v0.1 to v0.3 with a signature over the file (`cosign sign-blob --bundle`,
`sigstore sign`). Attestations are refused: they say something *about* a file, not that the
signer stands behind following it.

Everything below must verify, or the result is not `TRUSTED`: the signature over the file, the
certificate chain, the proof that the certificate was logged, an authenticated signing time
inside the certificate's validity, the transparency log entry, and the identity and issuer.

### The trusted root

Sigstore needs a file, `trusted_root.json`, with the certificate authorities and logs to
believe. Heimdall does not ship one and never downloads one. You import it:

```sh
cosign initialize                                 # downloads it and checks its signatures
find ~/.sigstore -name trusted_root.json
heim publisher sigstore-root <that file>          # shows its SHA-256; terminal and passphrase
```

Use a private Sigstore deployment by importing its root instead. There is one root at a time.

- **It goes stale on purpose.** After 90 days (`--max-age-days`) nothing signed with Sigstore
  verifies until you import a root again. That bounds how long a key that Sigstore has retired
  stays trusted here. `heim publisher list` shows the age.
- Between imports, Heimdall cannot learn that a log key or a CA was withdrawn.
- The age is counted from the import, on the local clock. Heimdall cannot tell whether the file
  was already old, so fetch it right before.

### Privacy

Verifying contacts nobody. *Signing* with the public Sigstore instance, which Heimdall does not
do, writes the signer's identity, such as an email address, to a public log
for good. Publishers who mind that should sign from a CI workflow, or use OMS with a key.

## Not done

- **Creating OMS signatures.** OMS requires ECDSA, and Heimdall keys are Ed25519; exporting
  would mean a second key.
- **Signing with a Sigstore identity.** It needs a browser sign-in and the network, which does
  not fit a program that has neither.
