# CLI reference

## Entry point

Run the unified command by path:

```bash
python3 forensic_reconstruction.py --help
python3 forensic_reconstruction.py --version
```

The command is independent of the current working directory because resources are resolved relative to the script.

## Pipeline commands

### `collect`

Creates a new run and collects bounded Git and session evidence. Required arguments are `--run`, `--subject`, `--since`, and at least one `--repo`. `--until` defaults to `now`. Repeat `--repo`, `--session-root`, and `--search-root` as needed. `--target` records a caller-supplied pointer or label verbatim and does not select a session.

```bash
python3 forensic_reconstruction.py collect \
  --run "$HOME/forensic-runs/example-audit" \
  --subject "example change" \
  --since "2026-04-18T09:00:00Z" \
  --until "2026-04-18T10:00:00Z" \
  --repo "$HOME/work/example-repository"
```

Collection refuses an existing run. `--run` is authoritative: if multiple directories named `forensic-runs` exist, pass an absolute path or set a shell-level `FORENSIC_RUNS_ROOT` convention and verify the resolved parent before collection.

Automatic session discovery uses a deliberately narrow envelope gate: the first nonblank record must be a parentless `type=session` object. The walker supports validated legacy and modern topologies, so a file that can be walked explicitly is not necessarily discoverable automatically. Record explicit scope decisions rather than assuming those surfaces are identical.

### `materialize`

Builds selected-session chronology, recovery diagnostics, and the merged timeline after the analyst records candidate exclusions.

```bash
python3 forensic_reconstruction.py materialize --run "$HOME/forensic-runs/example-audit"
```

### `status`

Reports readiness and gate problems. Add `--json` for machine-readable status.

```bash
python3 forensic_reconstruction.py status --run "$HOME/forensic-runs/example-audit" --json
```

### `validate`

Runs the bundle-v3 completion gate and receipt integrity checks.

```bash
python3 forensic_reconstruction.py validate --run "$HOME/forensic-runs/example-audit"
```

## Context commands

`context reconstruct` creates a frozen T0 inventory from a validated forensic run or explicitly selected sessions. `context validate` checks an inventory. `context inspect-source` exposes bounded source metadata or one exact raw entry. `context show` and `context diff` inspect bounded ancestry. `context interleaving` reports recorded interaction episodes and related bounded views.

Without `--entry`, `context inspect-source` pages the entry index. Its returned `response_candidates` are filtered to assistant entries on the current page, not necessarily the complete source-wide candidate set; use the page total and additional offsets for coverage. Interleaving summaries describe the entire selected cut even when the chosen row view is paginated.

Use command-specific help for exact options:

```bash
python3 forensic_reconstruction.py context --help
python3 forensic_reconstruction.py context reconstruct --help
python3 forensic_reconstruction.py context interleaving --help
```

## Primitive compatibility aliases

The unified command also forwards primitive arguments unchanged for `git`, `discover`, `partition`, `walk`, `recovery`, and `merge`. Direct script execution remains supported. The complete generated operational catalog is maintained only in `SKILL.md`.

## Exit behavior

Argument errors use `argparse` conventions. Operational errors are printed to standard error with a stable leading error code and return nonzero. Keyboard interruption returns 130. JSON-producing commands write their document to standard output.

A successful command establishes only its documented mechanical contract. It does not certify analyst conclusions or model-visible context.
