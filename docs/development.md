# Development

## Requirements

- Python 3.11 or newer
- Git
- A POSIX-like shell for documented command examples

Runtime and tests use only the Python standard library.

## Repository checks

Run from the repository root:

```bash
python3 tools/generate_script_catalog.py --check
python3 -m compileall -q forensic_reconstruction.py forensic_tool context_inventory scripts tools tests
python3 -m unittest discover -s tests -v
```

Inspect the command surface from more than one working directory:

```bash
python3 forensic_reconstruction.py --help
python3 forensic_reconstruction.py --version
(cd /tmp && python3 /absolute/path/to/forensic_reconstruction.py --version)
```

A symlinked root should behave the same as the direct root.

## Generated catalog

Each script in `scripts/` contains one metadata block. `tools/generate_script_catalog.py` validates IDs, roles, ordering, labels, summaries, stages, and outputs. It renders the catalog delimited by generated markers in `SKILL.md`.

After changing metadata:

```bash
python3 tools/generate_script_catalog.py --write
python3 tools/generate_script_catalog.py --check
```

Do not duplicate the full table in another document.

## Fixtures

All tests must use synthetic records and temporary directories. Git tests create controlled temporary repositories with explicit author and committer configuration. Tests must not depend on the parent checkout, a configured global Git identity, a particular home directory, or network access.

Permission-denial tests should skip explicitly when the effective environment can still read mode-restricted files, such as a privileged container.

## Executable modes

Keep `forensic_reconstruction.py` and operational pipeline scripts executable. Internal helper modules are not executable. Release archives and copy procedures must preserve these modes.

## Compatibility

When changing a machine-readable contract, update its independent version only when semantics require it, add migration notes, and test old/new boundaries. Keep `--version`, contract documentation, and runtime validators aligned.

## Privacy review

Before release, scan file names and contents for personal paths, organization-specific labels, private specimen identifiers, environment variable names tied to one workstation, and real evidence. Generic privacy guidance is expected; specimen details are not.
