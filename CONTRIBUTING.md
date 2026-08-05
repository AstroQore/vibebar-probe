# Contributing

VibeBar Probe is a privacy-sensitive collector. Read [AGENTS.md](AGENTS.md)
before changing parsers, payloads, enrollment, packaging, or systemd access.

Use a conventional topic branch and a dedicated worktree. Before opening a
pull request, run:

```sh
python3 -m venv .venv
.venv/bin/pip install -e .
.venv/bin/python -m unittest discover -s tests -v
bash -n scripts/install.sh scripts/update.sh scripts/package_release.sh scripts/migrate-legacy-dropin.sh
bash tests/test_update_migration.sh
```

Fixtures must be synthetic. Do not commit real hostnames, addresses, home
paths, account identifiers, credentials, transcripts, or state databases.
Protocol changes require a versioned schema and matching Python/Swift vectors.
