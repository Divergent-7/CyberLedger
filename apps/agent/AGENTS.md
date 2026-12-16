# `cyberledger-agent` Publishing Rules

Both `https://www.cyberledger.dev/install.sh` (Linux) and `https://www.cyberledger.dev/install.ps1` (Windows) install `cyberledger-agent` directly from PyPI without downloading the GitHub repository.

## When to publish to PyPI

Publish a new version of `cyberledger-agent` to PyPI whenever you ship changes that affect end-user host installations:

1. Any behavioral change or bug fix in `apps/agent/cyberledger_agent/` (CLI commands, firewall executors, Socket.io client, Fluent Bit relay, host setup/uninstall).
2. Any change to bundled host assets in `apps/agent/cyberledger_agent/assets/` (`cyberledger-agent.service`, `cyberledger-ufw.sudoers`, `fluent-bit.conf`, `fluent-bit-windows.conf`, `parsers.conf`, `allowlist.txt.example`).
3. Any dependency or Python compatibility change in `apps/agent/pyproject.toml`.

Do **not** publish to PyPI for test-only changes, docs-only edits that aren't needed on PyPI, or unrelated monorepo changes outside `apps/agent/`.

## Release checklist

1. Bump the version in both `apps/agent/pyproject.toml` (`version = "X.Y.Z"`) and `apps/agent/cyberledger_agent/__init__.py` (`__version__ = "X.Y.Z"`). PyPI rejects re-uploading an existing version number.
2. Run unit tests: `uv --directory apps/agent run --extra dev pytest`.
3. Clean old artifacts and build fresh distributions: `rm -rf apps/agent/dist && uv --directory apps/agent build`.
4. Verify the wheel contains all bundled assets (`allowlist.txt.example`, `cyberledger-agent.service`, `cyberledger-ufw.sudoers`, `fluent-bit.conf`, `fluent-bit-windows.conf`, `parsers.conf`).
5. Publish with `uv publish apps/agent/dist/*` (using a PyPI API token — never commit tokens to the repo).
