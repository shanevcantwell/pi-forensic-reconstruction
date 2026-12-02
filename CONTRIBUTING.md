# Contributing

Thank you for helping improve forensic-reconstruction.

## Scope

Version 1 is deliberately source-first and script-first. Contributions should preserve:

- the repository root as the Pi skill directory;
- the `forensic-reconstruction` skill name;
- Python standard-library-only runtime code;
- script-relative resource lookup;
- fail-closed bundle validation;
- synthetic, public-safe tests;
- no writes into the installation directory during normal runtime.

Packaging for PyPI, wheels, console entry points, extension code, daemons, telemetry, and network upload are outside the v1 scope.

## Development setup

Python 3.11 or newer and Git are required. No dependency installation is needed.

```bash
python3 tools/generate_script_catalog.py --check
python3 -m compileall -q forensic_reconstruction.py forensic_tool context_inventory scripts tools tests
python3 -m unittest discover -s tests -v
```

## Tests and fixtures

Use temporary directories and synthetic Git/session fixtures. Never contribute real session logs, run bundles, credentials, access tokens, personal paths, or evidence copied from an investigation. Tests must not depend on a particular checkout depth, user name, home directory, remote, branch, or network service.

When changing operational script metadata, regenerate `SKILL.md`:

```bash
python3 tools/generate_script_catalog.py --write
python3 tools/generate_script_catalog.py --check
```

Do not manually edit the generated catalog block.

## Change quality

- Keep machine contracts explicit and versioned independently.
- Add or update tests for behavior changes.
- Update focused documentation rather than duplicating the script catalog.
- Preserve executable modes on the root CLI and operational scripts.
- Run the full verification commands before requesting review.

By contributing, you agree that your contribution is licensed under Apache-2.0.
