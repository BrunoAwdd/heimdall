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

- [x] Hold the agent's actions while something it loads is not as you approved it: `heim approve --block`.
- [x] Say where it is enforced and where it is not ([REFERENCE.md](REFERENCE.md#stop-the-agent-approve---block)).
- [x] See what an update of a plugin changed before the agent can act on it: `heim changes --diff`.
- [ ] Try the block in each agent itself. Today it follows their documentation.
- [ ] OpenCode, which takes plugins instead of hooks.

## More agents and teams

- [x] The warning at session start for Codex, Gemini CLI and Qwen Code.
- [x] Cursor and Copilot, which have no global file: `heim install --project` for the policy of one repository.
- [ ] `scan --ask` with OpenCode, Gemini CLI and Qwen Code, once each is known to run without tools.
- [x] A ready GitHub Action for `heim audit` ([CI.md](CI.md#github-actions)).
- [ ] More publishers in the [catalog](../catalog/README.md). Today there is NVIDIA.
- [x] The global path and skills of xAI's own CLI, Grok Build.

## 1.0: something others can build on

- [x] A public [specification](SPEC.md) of the signature format, with test vectors and rules for new versions.
- [x] Fuzzing of what reads a signature, the trust store, the approved list or a hostile document
      ([fuzz/](../fuzz/README.md)).
- [ ] Longer fuzzing, on a schedule. So far each part ran for about a minute.
- [ ] Attacks that adapt to the policy, and more than the one test repository.
- [x] The trust decision (`classify`) shown right for all of its 128 inputs. That is a proof of the decision, not of the
      checks that feed it.
- [ ] An independent security audit.
- [ ] A signing key in hardware that asks for a touch. The system's keychain was looked at and
      [left out](REFERENCE.md#design-notes): an agent could use it.
