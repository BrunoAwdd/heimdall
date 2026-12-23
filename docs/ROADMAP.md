# Roadmap

What is done is in the [changelog](../CHANGELOG.md). What each defence covers, and what it does not, is in the
[threat model](THREAT-MODEL.md).

The first release will be **1.0**. There is no 0.4.

## Before 1.0

The code is there. What is missing is to see it work in real agents:

- [x] See `heim approve --block` stop [Claude Code and Codex](REFERENCE.md#stop-the-agent-approve---block).
- [ ] The same in Gemini CLI, Qwen Code, Grok Build and OpenCode, where possible. 1.0 does not wait for it, and the release names
      those in which it was not tried.
- [x] Measure Codex again with the current text of the policy ([what was measured](REFERENCE.md#what-was-measured)).
- [x] A first weekly run of the [fuzz targets](../fuzz/README.md) without findings (2026-12-23, 20 minutes for each).
- [x] CI on macOS (2026-12-23, on an Intel chip).
- [ ] The release and `npm install -g @atcapital/heim` ([RELEASING.md](RELEASING.md)).

## After 1.0

- [ ] An independent security audit. 1.0 comes without one, and says so.
- [ ] A signing key in hardware that asks for a touch. The system's keychain was looked at and
      [left out](REFERENCE.md#design-notes): an agent could use it.
- [ ] `scan --ask` with OpenCode, Gemini CLI and Qwen Code, once each is known to run without tools.
- [ ] More publishers in the [catalog](../catalog/README.md). Today there is NVIDIA.
- [ ] Run the [new attacks](../eval/README.md) with Claude Code and Codex, and write down the results.
- [ ] Attacks written against the answers of the agents, round after round.
