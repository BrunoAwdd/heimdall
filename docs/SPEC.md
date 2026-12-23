# Heimdall signature format

Status: versions 1 and 2 of the signature, version 1 of the trust store manifest. This text and the
[test vectors](#test-vectors) are enough to write another verifier. Where this text and the program disagree, one
of them has a bug: please report it.

The words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

What a signature means: the holder of a key authorized these exact bytes as instructions for an AI agent. It does not
mean that they are safe.

## 1. Common rules

- The files are UTF-8 text. Each line ends with one LF (`0x0A`), the last one too. CR and NUL MUST NOT occur.
- **One spelling.** A reader MUST reject a file that is not, byte for byte, what a writer would make from the values in
  it: other order, unknown, repeated or missing fields, more spaces, an empty line, data after the last line.
- An integer is an unsigned 64-bit number in decimal, without a sign or leading zeros.
- A hash is SHA-256, written as 64 lowercase hexadecimal digits, with `sha256:` before it where this text shows it.
- Base64 is the standard alphabet with padding (RFC 4648, section 4). A reader MUST reject text that does not encode
  back to itself.
- Signatures are Ed25519 (RFC 8032). A verifier MUST reject S that is not reduced modulo L, and keys and R of small order.
- A public key is its 32 bytes. Its **key id** is `sha256:` and the hash of those bytes. In a file it is one line of
  base64; a reader MAY accept any number of LF after it.

## 2. The signature file

The signature of `<name>` is the file `<name>.sig` in the same folder, at most 131,072 bytes.

```text
heimdall-signature v1
purpose: agent-instructions
scope: name:SKILL.md
digest: sha256:<hash of the document>
key-id: sha256:<key id of the signer>
issued-at: <seconds since 1970-01-01T00:00:00Z>
expires-at: none
signature: <base64 of 64 bytes>
```

| Field | Value |
| --- | --- |
| `purpose` | exactly `agent-instructions` |
| `scope` | `path:<absolute path>` or `name:<file name>`, see [scope](#scope) |
| `digest` | hash of all the bytes of the document, with no change to line ends or encoding |
| `expires-at` | `none`, or the first second at which the signature is no longer valid |

**Signed message.** The 21 ASCII bytes `HEIMDALL-SIGNATURE-V1`, one zero byte, and then every line before `signature:`,
each with its LF. The prefix is the same for versions 1 and 2; the first line of the file, which is signed, tells
them apart.

**Authorization id.** The SHA-256 of the signed message. It names this one authorization, where the digest names the
document.

### Version 2: more files under one signature

The first line is `heimdall-signature v2`, and between `expires-at` and `signature` there are 1 to 512 lines

```text
covers: <relative path> sha256:<hash of that file>
```

in ascending byte order of the paths, none of them twice. A path is relative to the folder of the document. It has 1 to
200 characters out of `A-Z a-z 0-9 . _ / + @ -`, does not start or end with `/`, does not start with `./`, and has no
`..` segment. A writer SHOULD NOT write `//` or `/./`; a reader accepts them.

A signature without such lines MUST be version 1.

### Scope

- `name:<file name>`: the document has exactly this name, in any folder. The value MUST NOT be empty or contain `/`.
- `path:<absolute path>`: the document is at this place. The value starts with `/` and one more character, with a drive
  (`C:\`), or with `\\`. To compare, a verifier resolves the *folder* of the document to its real path and appends the
  file name as it was given. It does not resolve the last name, so a link cannot borrow the authorization of
  the file that it points to.

A path of another system is well formed. It just does not match.

## 3. The trust bundle

The keys that a verifier accepts, and what was revoked. `heim bundle export` writes it; the local trust store has the
same files.

```text
trust/public.key           the authority that signs the manifest
trust/authorities/*.pub    other accepted keys
trust/authorities/*        other files, for the formats in FORMATS.md
trust/revocations.json     optional
trust/manifest             signed list of all of the above
```

```text
heimdall-store-manifest v1
sequence: <integer that grows with every change>
authority: <key id of public.key>
public-key: sha256:<hash of the file public.key>
revocations: sha256:<hash of revocations.json>
authority-file: <file name> sha256:<hash>
signature: <base64 of 64 bytes>
```

`revocations` is `absent` when there is no such file. There are 0 to 1,024 `authority-file` lines in ascending byte
order of the names, which have 1 to 128 characters out of `A-Z a-z 0-9 . _ -`. The manifest has at most 65,536 bytes.
The signed message is `HEIMDALL-MANIFEST-V1`, one zero byte, and every line before `signature:`.

`revocations.json`:

```json
{
  "version": 1,
  "keys": [{ "key_id": "sha256:<key id>", "revoked_at": 1700000000 }],
  "documents": [{ "digest": "sha256:<hash>", "path": "/for/information", "revoked_at": 1700000000 }]
}
```

`keys` and `documents` MAY be missing. A reader MUST reject unknown fields, another `version` and malformed hashes. The
`digest` of a document is that of its content or an authorization id.

Before it uses anything of a bundle, a verifier MUST check that

1. the manifest is signed by the key in `public.key`, and `authority` is the id of that key;
2. the files on disk are exactly the listed ones, with the listed hashes;
3. that key id is the one its operator **pinned**, by a way that whoever changes the bundle cannot change;
4. `sequence` is not below the minimum of its operator, when there is one.

A bundle proves nothing by itself: anybody can make a consistent one with a key of their own.

## 4. The decision

The result is one of eight states. The first row that applies decides.

| | State | When | Exit code |
| --- | --- | --- | --- |
| 1 | `ERROR` | the bundle does not pass section 3, the document or the signature cannot be read, or the signature file breaks a rule of section 2 | 1 |
| 2 | `UNSIGNED` | there is no signature file | 10 |
| 3 | `UNKNOWN_SIGNER` | `key-id` is not among the accepted keys | 12 |
| 4 | `TAMPERED` | the signature does not verify, the digest differs, or a covered file is missing, differs, is above 8 MiB, or is really outside the folder of the document | 11 |
| 5 | `REVOKED` | the key, the digest or the authorization id is revoked | 13 |
| 6 | `EXPIRED` | the clock is at `expires-at` or later | 14 |
| 7 | `SCOPE_MISMATCH` | the document is outside the scope | 15 |
| 8 | `TRUSTED` | none of the above | 0 |

Only `TRUSTED` authorizes anything. A program that uses the result MUST treat every other state, and every exit code
that it does not know, as not trusted.

## 5. New versions

- Any change to what a file may contain, or to what is signed, gets a new number in the first line.
- A verifier MUST answer `ERROR` to a number that it does not know. It MUST NOT skip a field that it does not know.
- A version that is published does not change its meaning. A new version uses the prefix of section 2 only if no message
  can be read as one of an older version, which the first line ensures.
- Each kind of signed text has its own prefix. In use are `HEIMDALL-SIGNATURE-V1`, `HEIMDALL-MANIFEST-V1` and
  `HEIMDALL-APPROVED-V1` (the local list of `heim approve`, which no other program needs to read).

## Test vectors

[`tests/fixtures/spec`](../tests/fixtures/spec) has a bundle and one folder for each case. `vectors.json` has the pin,
the clock to use (`now`), the seeds of the four keys and, for each case, the document, the expected state and the reason.
The keys are public: never accept them anywhere else.

A verifier conforms when it opens the bundle with the pin and gives every case its state. The clock matters only for the cases with an
expiry, which stay as they are until the year 2100. The bytes must stay as they are, so check them out without changing line ends.

```sh
cd tests/fixtures/spec
heim verify cases/trusted/SKILL.md --bundle bundle --pin sha256:34750f98bd59fcfc946da45aaabe933be154a4b5094e1c4abf42866505f3c97e
```

`tests/spec.rs` makes the vectors, and checks that the program still writes the same bytes and gives the same states.
