# Scan only what a branch changed

`--changed-from REF` reports only the findings in files your branch changed, so a pull request is not buried under findings that were already there. It was added after v0.6.0.

```sh
agent-latch scan . --changed-from origin/main --fail-on high
```

## What counts as changed

A file is compared with its version where your branch left `REF` (the merge base of `REF` and `HEAD`), so later commits on `REF` are not counted against you. Committed, staged, unstaged and new files all count, including files Git ignores (such as a local `.env`), because they are not at the merge base. A renamed file counts as new. A change to line endings only does not count.

The whole project is still scanned; only the report is narrowed. Every report says so and gives the number of findings left out. `--fail-on` applies to the findings that are shown.

## In CI

The base branch and the history back to it must be in the checkout. On GitHub Actions:

```yaml
on: pull_request

jobs:
  agent-latch:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0
      - uses: actions/setup-python@v7
        with:
          python-version: "3.13"
      - run: pip install agentlatch-security   # needs a release newer than v0.6.0
      - run: agent-latch scan . --changed-from "origin/$BASE" --fail-on high
        env:
          BASE: ${{ github.base_ref }}
```

The composite Action does not have this option yet.

## Limits

- It works by file, not by line: an old finding in a file you touched is still shown.
- A change can cause a finding in a file it did not touch, and that finding is left out. For example, adding an existing file to a manifest's `prompt_templates`. Keep a full scan on your main branch.
- A new advisory against a dependency file you did not change (`--dependencies`) is left out too.
- A SARIF report narrowed this way lists fewer alerts, so do not upload it as the scan of your main branch: code scanning would close the alerts that are missing.

## When it cannot tell

The command exits `2`, and reports nothing, when the folder is not in a Git repository, `git` is not installed, `REF` is unknown, or there is no common commit (usually a shallow clone). A file it cannot compare, such as one in a submodule, is reported.

It runs `git` only to read commits (`rev-parse`, `merge-base`, `ls-tree`) and hashes the files itself, so filters, diff tools and hooks named in the scanned project's Git configuration do not run, and nothing is fetched.
