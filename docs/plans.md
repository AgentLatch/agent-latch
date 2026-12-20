# Free core and paid packages

**AgentLatch is free.** The package `agentlatch-security`, with the commands `agent-latch` and `agent-latch-runtime`, is open source under the [MIT license](../LICENSE). You can use it at work, in a product, on any number of projects and machines, change it and share it. The only condition is the MIT one: keep the copyright and license notice with copies. There is no account, no license key, no usage limit and no time limit, and nothing in it checks for payment.

Some optional add-on packages are planned as paid products for teams that want AgentLatch connected to their own systems. **They are not on sale yet, and there is no price list.** Their commercial terms are still in [legal review](connector-licensing.md#8-legal-review). This page will hold the terms when they exist.

## What is free and what is planned as paid

| | Free, MIT | Planned as paid |
|---|---|---|
| Static scanner, every rule, all report formats | Yes | |
| GitHub Action, pre-commit hook, container images | Yes | |
| Runtime proxy, recording, import and reports | Yes | |
| The runtime gates in the current release | Yes | See the note below |
| Local sealed event store (`--database FILE`), ledger, anchors, `verify` | Yes | |
| The connector and gate plugin interfaces, for packages you write yourself | Yes | |
| Connectors and stores for other systems, for example PostgreSQL | | Yes |

**About the gates.** All seven runtime gates in this repository are free today. Some may move to a paid package in a later release. If that happens, the release notes will say so. Every version already published stays under MIT, with the gates it contains.

## What paying will never be needed for

- Running, changing or sharing the core, including at work or in a commercial product.
- Reading your own data. Events are kept in files and databases that belong to you, in formats your own tools can read.
- Writing a connector or a gate of your own. The [connector](connectors.md) and [gate plugin](gate-plugins.md) contracts are part of the MIT core.

Installing the core never installs, downloads or asks for a paid package.

## If you use a paid package

These are design rules, described in full in [connector-licensing.md](connector-licensing.md):

- It needs a license file, which is checked on your machine. Nothing is sent to AgentLatch, and nothing is counted.
- A missing or expired license never touches the scanner, the proxy or your agent. If you name a connector whose license cannot be used, `import-logs` stops at the start with exit `2` and says why. Leave that connector out of the command and everything else runs as before. A license that runs out later stops only that connector.
- Your data is never deleted or locked.
- It sends events only to the destination you configure, and only when you name it in a command.

## Support and upgrades

| | What to expect |
|---|---|
| Free core | Questions and bugs through [GitHub issues](https://github.com/AgentLatch/agent-latch/issues) and [discussions](https://github.com/AgentLatch/agent-latch/discussions). No answer time is promised |
| Security problems | Report them privately: [SECURITY.md](../SECURITY.md) |
| Paid packages | Support terms are not decided. They will be part of the commercial terms |

AgentLatch is an early proof of concept (versions below 1.0), so a minor version can change behavior. Read the [release notes](https://github.com/AgentLatch/agent-latch/tree/main/docs/release-notes) before you upgrade, and pin an exact version in CI, for example `agentlatch-security==0.6.0`. Fixes go into the next release; older versions do not get separate fixes today.

Add-on packages have their own versions. The core checks that it can work with each one, and says which side to upgrade when it cannot.

## Questions

**Can my company use AgentLatch without paying?** Yes. The MIT license allows commercial use.

**Will a feature I use stop working because I have not paid?** Not in a version you already have. The core holds no license check.

**Can I buy a paid package today?** No. If you are interested, say so in [discussions](https://github.com/AgentLatch/agent-latch/discussions). Do not post confidential details there.

AgentLatch reports selected risks. Neither the free core nor a paid package is a guarantee that an agent is secure.
