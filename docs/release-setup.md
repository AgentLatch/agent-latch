# Releasing AgentLatch

How to cut a release, what the release script changes, and where each release ends up. `X.Y.Z` stands for the new version.

## Steps

1. **Before:** every user-visible change is listed in [release-notes/unreleased.md](release-notes/unreleased.md). If dependencies in `pyproject.toml` changed, `docker/requirements-*.txt` was updated with `scripts/update-docker-locks.sh`.
2. **Prepare**, on a new branch from an up-to-date `main`:
   ```sh
   python -I scripts/release.py X.Y.Z
   ```
   Write the opening paragraph of `docs/release-notes/vX.Y.Z.md`, run `python -m pytest` and `ruff check .`, review the diff, and merge the pull request.
3. **Try it on TestPyPI:**
   ```sh
   gh workflow run publish.yml --ref main -f repository=testpypi
   python3 -m venv /tmp/try-release
   /tmp/try-release/bin/pip install --index-url https://test.pypi.org/simple/ \
     --extra-index-url https://pypi.org/simple/ "agentlatch-security[js]==X.Y.Z"
   /tmp/try-release/bin/agent-latch demo --plain --no-html
   ```
   TestPyPI can take a few minutes to list a new version.
4. **Publish**, from an updated `main`:
   ```sh
   git checkout main && git pull
   gh release create vX.Y.Z --target main --title "vX.Y.Z" --notes-file docs/release-notes/vX.Y.Z.md
   ```
5. **Approve the PyPI upload.** The `Publish to PyPI` run waits for a reviewer: open it, choose **Review deployments**, tick `pypi` and approve.
6. **Check** that every run succeeded (`gh run list --limit 6`) and go through the table under [Where a release goes](#where-a-release-goes).

A PyPI version can never be replaced or reused. Fix a bad release with a new patch version.

## What the script changes

`scripts/release.py` only edits files. It runs no git command and publishes nothing.

| File | What changes |
|---|---|
| `pyproject.toml`, `src/agent_latch/__init__.py` | the package version |
| `README.md`, `docs/ci.md` | the Action tag, pre-commit `rev` and pinned `pip install` in the examples |
| `AGENTS.md`, `llms.txt` | the current version and the Action tag; `llms.txt` also gains a link to the new notes |
| `docs/docker-setup.md`, `docs/gate-plugins.md`, `docs/connectors.md` | example version numbers |
| `docs/release-notes/vX.Y.Z.md` | new: the content of `unreleased.md`, without empty sections |
| `docs/release-notes/unreleased.md` | emptied for the next changes |

It stops without writing anything if the version is not newer, the notes list no change, or a version reference already disagrees. `python -I scripts/release.py --check` lists those. Sentences such as "needs vX.Y.Z or later" record history and are left alone.

## Where a release goes

Publishing the GitHub release starts `publish.yml` and `images.yml`. Only the PyPI package comes from PyPI: the images, the Action and the pre-commit hook are all built from the repository at the release tag.

| Channel | What happens | What you do | What users do |
|---|---|---|---|
| PyPI (`agentlatch-security`) | built and uploaded by `publish.yml` | approve the `pypi` deployment | `pipx upgrade agentlatch-security` |
| Container images on GHCR (`agent-latch`, `agent-latch-runtime`) | built and pushed by `images.yml`, tagged `X.Y.Z`, `X.Y` and `latest` | nothing | `docker pull` the new tag (`latest` is not pulled again by itself) |
| GitHub Action | `uses: AgentLatch/agent-latch@vX.Y.Z` works as soon as the tag exists | nothing | change the tag in their workflow |
| [GitHub Marketplace](https://github.com/marketplace/actions/agentlatch-scan) | the listing shows releases published to it | check that it shows `vX.Y.Z` as latest | nothing |
| pre-commit | reads the tag from the repository | nothing | `pre-commit autoupdate` |

If the Marketplace does not show the new version, edit the release on github.com, tick **Publish this Action to the GitHub Marketplace** and save. GitHub documents this only for the web page, not for `gh`.

The JavaScript/TypeScript parser (`[js]`) is not in the images or the Action.
