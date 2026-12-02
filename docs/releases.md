# Releases

## Release model

Version 1 is distributed as a source tree. A release archive must unpack to a directory that is itself the `forensic-reconstruction` skill. No wheel, PyPI artifact, console entry point, or extension package is part of v1.

The canonical release version is the single line in `VERSION`. `--version` also reports independent contract versions; verify those values against their validators before preparing a release.

## Candidate checklist

1. Confirm the working tree contains only intended public files.
2. Confirm operational executable modes are preserved.
3. Run the generated catalog check.
4. Compile every shipped Python source and test.
5. Run the complete unittest discovery suite.
6. Run help and version commands from the root, an unrelated directory, and a symlinked root.
7. Scan names and contents for sensitive or environment-specific material.
8. Review `CHANGELOG.md` and avoid claiming publication before publication occurs.
9. Verify `LICENSE`, `NOTICE`, security guidance, and source archive contents.

## Archive validation

Test the actual unpacked archive, not only the development checkout. The unpacked tree should run without installation:

```bash
python3 forensic_reconstruction.py --version
python3 tools/generate_script_catalog.py --check
python3 -m unittest discover -s tests -v
```

Optionally symlink the unpacked directory into the Pi skills directory and rerun the command checks.

## Version changes

Update `VERSION` and add a changelog entry for a release. Do not infer independent contract versions from the release number. If a contract changes, document compatibility and migration behavior in the same release preparation.

## Publication boundary

Creating tags, remotes, hosted repositories, releases, or package-index artifacts is a separate authorized action. Local candidate preparation does not perform or claim any of those actions.
