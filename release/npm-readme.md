# heim

**Your AI agent obeys any `AGENTS.md` it finds. `heim` makes sure it was yours.**

```sh
npm install -g @atcapital/heim
heim scan --global     # reads only: what your agents already load by themselves
heim setup             # turns it on: shows a plan, then asks for a passphrase
```

It signs the instructions you accept, tells you when a skill, plugin or hook changes, and teaches Claude Code,
Codex and seven other agents to check before they obey. It is not a sandbox: the agent has to cooperate.

This package has no install script and downloads nothing. The program for your system comes as a package of its
own, built from the public source by GitHub Actions.

Everything else, limits included: <https://github.com/BrunoAwdd/heimdall>
