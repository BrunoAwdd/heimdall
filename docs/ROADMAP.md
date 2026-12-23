# Roadmap

What is done is in the [changelog](../CHANGELOG.md). What each defence covers, and what it does not, is in the
[threat model](THREAT-MODEL.md).

## Now: 0.4

- [x] `heim approve` and `heim changes`: notice when a skill, plugin, hook or MCP server changes.
- [x] Programs for Linux, macOS and Windows, and the npm packages ([RELEASING.md](RELEASING.md)).
- [ ] The first release and `npm install -g @atcapital/heim`.
- [ ] Measure Codex again. Its 76 sessions used an earlier text of the policy; Claude Code was measured
      again with the current one ([what was measured](REFERENCE.md#what-was-measured)).

## Next: block, not only warn

Today the agent has to cooperate. The aim is a check it cannot skip.

- [ ] Find out what the hooks of each agent can really stop, starting with Claude Code (`PreToolUse`,
      `UserPromptSubmit`) and Codex.
- [ ] Hold the agent's actions while something it loads is not as you approved it.
- [ ] Look at an update of a plugin before it replaces the old one, as `heim update` does for skills.
- [ ] Call it enforced only where an agent offers real control, and say where it does not. Agents load some
      files before any hook runs, so it may stay partial.

## More agents and teams

- [ ] The warning at session start for agents other than Claude Code.
- [ ] Cursor and Copilot, which have no global file: `heim install --project` for the policy of one repository.
- [ ] `scan --ask` with OpenCode, Gemini CLI and Qwen Code, once each is known to run without tools.
- [ ] A ready GitHub Action for `heim audit`.
- [ ] More publishers in the [catalog](../catalog/README.md). Today there is NVIDIA.
- [ ] The global path of xAI's own CLI. `grok` is the community's.

## 1.0: something others can build on

- [ ] A public specification of the signature format, with test vectors and rules for new versions. The
      [current text](../rfc.md) describes an older state.
- [ ] Fuzzing of everything that reads a signature, the trust store or the approved list.
- [ ] Attacks that adapt to the policy, and more than the one test repository.
- [ ] A formal proof of the trust decision (`classify`), which is tested over all of its inputs today.
- [ ] An independent security audit.
- [ ] The private key in the system's keychain.
