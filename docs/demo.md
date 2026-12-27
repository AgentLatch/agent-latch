# Try AgentLatch with the built-in demo

`agent-latch demo` scans a deliberately insecure example agent that ships with the package, so you can see what a report looks like before you scan your own project. It needs AgentLatch v0.7.0 or later.

```sh
pipx install agentlatch-security
agent-latch demo
```

It does two things:

1. Writes the example to `~/agent-latch/demo/vulnerable-agent/`, so you can open the lines the findings point to.
2. Runs the normal static scan on that folder, including the HTML report.

Nothing in the example is run, and nothing leaves your machine. The credentials in it are fake. Do not copy or deploy the code.

## What you should see

Findings in the manifest, the Python code, two prompt files and a config file: command injection, fake credentials, missing approval steps, injected instructions in a prompt and more. The [example's README](../examples/vulnerable-agent/README.md) lists each one with its rule and reason. The findings are planted, so they say nothing about your own projects.

## Try a fix

Edit a file in the demo folder and run `agent-latch demo` again. The command never overwrites a file that exists, so your change is scanned and the finding should be gone. It tells you which files you changed. Delete the folder to get the original back.

## Options

| Option | Effect |
|---|---|
| `--dir DIR` | Write the example somewhere else. |
| `--plain` | Plain-text report even in a terminal. |
| `--no-html` | Do not write the HTML report. |

The exit code is `0` when the demo ran, whatever it found, and `2` when the folder could not be written.

`demo` is now a command name. To scan your own folder called `demo`, run `agent-latch ./demo`.

This is the static scanner only. To try the runtime monitor, use `agent-latch-runtime demo` (needs the `runtime` extra; see [runtime.md](runtime.md)).
