# Fuzzing

Random and mutated input for everything that reads data somebody else may have written. Not part of the build of `heim`.

| Target | Reads | Must hold |
| --- | --- | --- |
| `signature` | `.sig` files | what parses is written back as the same bytes |
| `store` | manifest, keys, publishers, revocations, anchor, settings | the same, for the manifest and the keys |
| `approved` | the list of `heim approve` | the same |
| `document` | instruction files, code, agents' settings | the scan ends, and no line leaves the frame of `heim review` |
| `oms` | OpenSSF Model Signing bundles | no crash |

```sh
cargo install --locked cargo-fuzz        # needs the nightly toolchain
bash fuzz/seeds.sh signature
cargo +nightly fuzz run signature -- -max_total_time=60
```

GitHub runs every target for 20 minutes each Monday (`.github/workflows/fuzz.yml`) and keeps the input of a failure.

For `document` add `-max_len=4096`, or most of the time goes into a few long files. Not covered: Sigstore bundles, which
another library reads, and the file with the private key, where each try would cost a full key derivation.
