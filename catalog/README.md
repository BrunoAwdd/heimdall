# Catalog

One file per publisher whose skills `heim add` can find. The files are compiled into `heim`,
so the list changes only with a new version, and reading it needs no network.

**Being listed grants nothing.** An entry says where a publisher keeps its skills and which key
it signs with. The person running `heim add` still sees the key and confirms with a passphrase,
and only the version they confirmed becomes `TRUSTED`.

## Adding a publisher

Open a pull request with `<name>.toml` and its line in `src/catalog.rs`. An entry needs:

- `repository`: an `https://` Git repository the publisher controls, with one signed folder per
  skill under `folder`. Each must hold a `skill.oms.sig` (OpenSSF Model Signing).
- `method` with `ca`, `public_key`, or `identity` and `issuer`, as in `docs/FORMATS.md`.
- `key_id`: what `heim publisher add` shows for that key or CA. Not for `sigstore`.
- `evidence`: a page **on the publisher's own site** that names the key. A repository alone is
  not enough: whoever takes it over could replace both the skills and the key.

The reviewer downloads the key again from the publisher and compares the key id, and installs one
skill from the entry before merging.
