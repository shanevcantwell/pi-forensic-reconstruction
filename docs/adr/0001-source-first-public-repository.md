# ADR 0001: Source-first public repository

- Status: Accepted for v1
- Date: 2026-03-06

## Context

The project is both a Pi skill and a collection of Python programs. Operators need the skill document, scripts, schemas, and tests to remain adjacent so script-relative resources and generated documentation stay inspectable.

A packaging-first layout would introduce a second installation model and could separate the executable methodology from the code and schema it governs. The v1 runtime has no third-party Python dependencies and does not need a package index.

## Decision

The repository root is the `forensic-reconstruction` skill directory. The repository may have a different hosting name, but the skill name remains stable for command compatibility.

The primary command is executed as a script:

```bash
python3 forensic_reconstruction.py --help
```

Clone or release-archive installation is supported, with an optional symlink from the Pi skills directory. Resource lookup remains relative to the script location.

Version 1 will not include:

- a wheel or PyPI distribution;
- `pyproject.toml` or a console entry point;
- a Pi extension or TypeScript implementation;
- a daemon, telemetry, or network upload.

## Consequences

The source tree is directly runnable and auditable. Executable modes matter for the root CLI and operational scripts. CI must test direct and symlinked roots and arbitrary working directories. Release archives must preserve the complete root-as-skill tree.

A future packaging or extension proposal requires a new ADR and must not silently change the v1 evidence contracts or installation-root write boundary.
