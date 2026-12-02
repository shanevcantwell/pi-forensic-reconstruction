# pi-forensic-reconstruction

`forensic-reconstruction` is a local, source-first Pi skill and Python toolkit
for reconstructing bounded events from Git history, Pi session records, and
filesystem corroboration. It produces durable evidence indexes, chronology,
recovery diagnostics, a merged timeline, findings, and a validated report.

The repository root is the skill directory. The Pi skill name remains
`forensic-reconstruction`, regardless of the outer directory name.

## What it is for

Use the toolkit when you need to investigate questions such as:

- What committed and in-place changes occurred in a bounded time window?
- Which session records contain an exact subject label or quoted subject text?
- Which candidate sessions were selected or excluded, and on what evidence?
- What recovery, continuation, or missing-result signals were recorded?
- Which claims are findings, contradictions, observations, corroborators, or gaps?
- Does a completed run satisfy the public bundle and receipt contracts?

The workflow is intentionally analyst-in-the-loop. Collection and validation do
not replace evidentiary judgment.

## Operating model

A reconstruction progresses through explicit stages:

1. Define the subject, time window, repositories, and optional evidence roots.
2. Collect into a new run; never reuse an old run for changed source evidence.
3. Review every discovered candidate and ground any exclusion in staged evidence.
4. Materialize selected-session chronology and mechanical recovery diagnostics.
5. Author findings, gaps, contradictions, segmentation, and the final report.
6. Inspect readiness and run the completion gate.
7. Optionally create a separate frozen context inventory for bounded raw views.

Source repositories and session logs are treated as read-only. Generated files
are written beneath the caller-selected run, with sibling lock, staging,
pending, and rollback paths used for transactional publication.

The tool keeps machine evidence and analyst interpretation separate. Receipts
own generated mechanical artifacts; they do not claim ownership of findings or
reports. This lets an analyst amend conclusions without silently changing the
collected source binding.

## Fidelity boundary

The main forensic bundle combines Git, persisted session records, and file
corroboration. Its completion gate validates structure, references, coverage,
and report grammar. A zero exit does not prove a finding true.

The optional context inventory is a `T0_RAW_GRAPH` view: frozen raw bytes,
topology, physical pointers, and branch-correct response-parent cuts. It does
not claim that persisted records reached a model.

Recorded subagent interleaving is also a bounded persisted-record view. It does
not certify human authorship, child receipt, successful child work, or runtime
model visibility.

See [Bundle contracts](docs/bundle-contracts.md) and
[Architecture](docs/architecture.md).

## Requirements

- Python 3.11 or newer
- Git available on `PATH`
- A POSIX-like shell for the documented examples
- Local read access to the repositories and session evidence being examined

The runtime uses only the Python standard library. There is no wheel, PyPI
package, extension, daemon, telemetry, or network upload in v1.

## Privacy warning

Forensic inputs and outputs may contain source code, prompts, user prose, model
output, local paths, repository metadata, identifiers, and credentials.

Do not collect directly from an active session file that is still changing.
Stop the writer or create a stable, read-only evidence copy first.

Use narrow scope, protected output directories, and an explicit retention plan.
Never publish a real run bundle as a fixture. Validation means structurally
complete, not safe to disclose.

Read [Privacy and evidence handling](docs/privacy.md) before using real evidence.

## Install

Clone the source or unpack a future release archive into a stable directory.
The resulting directory itself is the skill:

```bash
git clone https://github.com/shanevcantwell/pi-forensic-reconstruction.git \
  "$HOME/src/pi-forensic-reconstruction"
python3 "$HOME/src/pi-forensic-reconstruction/forensic_reconstruction.py" --version
```

A release archive requires no build or package installation. Unpack it and run the same root script. Until `v1.0.0` is tagged, clone `main` only for release-candidate evaluation.

Expose either installation to Pi under the compatible skill name:

```bash
mkdir -p "$HOME/.pi/agent/skills"
ln -s "$HOME/src/pi-forensic-reconstruction" \
  "$HOME/.pi/agent/skills/forensic-reconstruction"
```

Repository publication and a versioned release are separate actions. This documentation does not claim that `v1.0.0` has been released.

## Quick start

Set explicit paths in every shell call:

```bash
SKILL_DIR="${FORENSIC_RECONSTRUCTION_SKILL_DIR:-$HOME/.pi/agent/skills/forensic-reconstruction}"
RUN="${FORENSIC_RUNS_ROOT:-$HOME/forensic-runs}/2026-04-18-example-audit"
```

`~` is the process user's home, not a guarantee about an operator-facing repository. If more than one directory named `forensic-runs` exists, set `FORENSIC_RUNS_ROOT` to an absolute path and verify it with `readlink -f` before collection. The consumed run is the exact path passed to `--run`.

Collect into a new run directory:

```bash
SKILL_DIR="${FORENSIC_RECONSTRUCTION_SKILL_DIR:-$HOME/.pi/agent/skills/forensic-reconstruction}"
RUN="${FORENSIC_RUNS_ROOT:-$HOME/forensic-runs}/2026-04-18-example-audit"
python3 "$SKILL_DIR/forensic_reconstruction.py" collect \
  --run "$RUN" \
  --subject "example-service deployment audit" \
  --target "example-service deployment audit" \
  --since "2026-04-18T09:00:00Z" \
  --until "2026-04-18T10:00:00Z" \
  --repo "$HOME/work/example-repository" \
  --session-root "$HOME/.pi/agent/sessions"
```

Review `02-candidates.jsonl`, inspect exact source labels as needed, and record
structured exclusions in `03-excluded-candidates.txt`.

Materialize mechanical evidence:

```bash
SKILL_DIR="${FORENSIC_RECONSTRUCTION_SKILL_DIR:-$HOME/.pi/agent/skills/forensic-reconstruction}"
RUN="${FORENSIC_RUNS_ROOT:-$HOME/forensic-runs}/2026-04-18-example-audit"
python3 "$SKILL_DIR/forensic_reconstruction.py" materialize --run "$RUN"
```

Author the findings ledger, segmentation, report, and run README according to
[SKILL.md](SKILL.md). Then inspect and validate:

```bash
SKILL_DIR="${FORENSIC_RECONSTRUCTION_SKILL_DIR:-$HOME/.pi/agent/skills/forensic-reconstruction}"
RUN="${FORENSIC_RUNS_ROOT:-$HOME/forensic-runs}/2026-04-18-example-audit"
python3 "$SKILL_DIR/forensic_reconstruction.py" status --run "$RUN" --json &&
python3 "$SKILL_DIR/forensic_reconstruction.py" validate --run "$RUN"
```

For exact command options, see [CLI reference](docs/cli.md).

## Artifact map

A run is an evidence bundle, not a single report. Important artifacts include:

- `00-scope-and-method.md`: analyst-readable scope and method.
- `00-repos.txt`: resolved repository roots.
- `00-search-terms.txt`: recorded discovery terms.
- `01-git-evidence.md`: bounded index into Git evidence.
- `01-git-window.jsonl`: commits in the requested time window.
- `01-git-origin*.jsonl`: unbounded subject-origin history.
- `02-candidates.jsonl`: discovered session candidates.
- `02-session-evidence.md`: analyst-grounded candidate and identity evidence.
- `03-selected-sessions.txt`: selected source paths.
- `03-excluded-candidates.txt`: structured, evidence-backed exclusions.
- `03-recovery-decisions.tsv`: machine and analyst recovery decisions.
- `04-session-*.chrono.jsonl`: all-leaves selected-session chronology.
- `04-session-*.err`: walker diagnostics.
- `04-recovery-*.jsonl`: recovery diagnostics.
- `05-timeline.jsonl`: normalized merged timeline.
- `06-stat.tsv`: file-stat corroborators.
- `07-findings.tsv`: exact analyst findings ledger.
- `segments.json` and `segments.md`: per-session semantic coverage.
- `REPORT.md`: final analyst report.
- `forensic-tool.json`: receipt, inputs, producer hashes, and managed artifacts.

The optional context inventory is written to a separate caller-selected output
path, commonly beneath the run as `context/`.

## Validation axes

Keep these questions separate:

1. Does the bundle satisfy forensic schema version 3?
2. Do managed files and source bytes match receipt schema version 1?
3. Is publication free of a pending interrupted transaction?
4. Are every selected session and every ledger support chain accounted for?
5. Are semantic conclusions grounded in cited evidence?
6. Is model-visible context actually established, or still an explicit gap?

`status` reports readiness across relevant axes. `validate` enforces the
completion gate and receipt integrity. Neither command declassifies evidence.

## Version output

```bash
python3 forensic_reconstruction.py --version
```

The first line is `pi-forensic-reconstruction 1.0.0`; subsequent lines report the independent bundle, receipt, context inventory, interleaving, and script metadata contract versions.

## Development commands

No dependency installation is required:

```bash
python3 tools/generate_script_catalog.py --check
python3 -m compileall -q \
  forensic_reconstruction.py forensic_tool context_inventory scripts tools tests
python3 -m unittest discover -s tests -v
```

When operational script metadata changes, regenerate the catalog owned by
`SKILL.md`:

```bash
python3 tools/generate_script_catalog.py --write
python3 tools/generate_script_catalog.py --check
```

The complete generated script table is intentionally not duplicated here.
See [Development](docs/development.md) and [Contributing](CONTRIBUTING.md).

## Project documents

- [Executable methodology](SKILL.md)
- [Architecture](docs/architecture.md)
- [CLI reference](docs/cli.md)
- [Bundle contracts](docs/bundle-contracts.md)
- [Privacy](docs/privacy.md)
- [Development](docs/development.md)
- [Releases](docs/releases.md)
- [Extension seam](docs/extension-seam.md)
- [Source-first ADR](docs/adr/0001-source-first-public-repository.md)
- [Roadmap](ROADMAP.md)
- [Security policy](SECURITY.md)
- [Changelog](CHANGELOG.md)

## License

Licensed under Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
