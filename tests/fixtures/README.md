# Fixtures

Everything here is inert. No test contacts a network service.

| Path | Origin |
|---|---|
| `spec/` | Test vectors of [docs/SPEC.md](../../docs/SPEC.md), made by `tests/spec.rs`. Their keys are public. |
| `oms/*.sig`, `oms/*.pub`, `oms/*.pem` | Made by `oms/generate.py` with the reference implementation, [`model-signing` 1.1.1](https://pypi.org/project/model-signing/1.1.1/), and throwaway keys that were not kept. |
| `oms/spec-vectors/`, `sigstore/oms-spec-vector.json` | Test vectors of the [OMS specification](https://github.com/ossf/model-signing-spec), `test-vectors/v1.0/` at commit `91bf841`, Apache-2.0. The second is `valid/sigstore.bundle.json`. |
| `sigstore/staging-rekor-v2.txt*`, `sigstore/a.dsse.*` | Test assets of [`sigstore-python`](https://github.com/sigstore/sigstore-python), `test/assets/` at commit `71b63df`, Apache-2.0. |
| `sigstore/root-*.json` | Trusted roots of the public-good and staging Sigstore instances, as shipped in the `sigstore-trust-root` 0.18.0 crate, Apache-2.0. |

The roots are here to test with. Do not import them: get a current one from a
Sigstore client, as `docs/FORMATS.md` explains.
