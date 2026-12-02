# Bundle contracts

## Independent versioning

The project has several machine contracts. They are intentionally not collapsed into one version number:

| Contract | Current version | Authority |
|---|---:|---|
| Forensic run bundle | 3 | `run_bundle_schema.json` and `scripts/validate_run_bundle.py` |
| Tool receipt | 1 | `forensic_tool/receipt.py` |
| Context inventory | 1 | `context_inventory/model.py` and `context_inventory/bundle.py` |
| Recorded interleaving | 2 | `context_inventory/interleaving.py` |
| Script metadata | 1 | Metadata blocks parsed by `tools/generate_script_catalog.py` |

The release version is stored in `VERSION` and reported alongside these values by `--version`.

## Forensic run bundle

A run combines machine-generated evidence with analyst-owned interpretation. The v3 schema defines required names, selected-session relationships, recovery artifacts, finding-ledger grammar, segmentation, and report markers.

Machine generation does not own the final findings, report, or semantic decisions. The completion gate validates shape, references, coverage, and required report surfaces. It cannot prove that a statement is true.

### Findings ledger

`07-findings.tsv` uses the exact header declared in `run_bundle_schema.json`. Finding IDs match `[A-Z][A-Z0-9]*-[a-z][a-z0-9-]*`. `supports` is canonical sorted-unique JSON; an edge points from an evidence row to the synthesis row it supports. Chains may pass through intermediate rows, but every leaf must terminate in accepted evidence.

Accepted terminal-evidence artifacts are:

- `01-git-window.jsonl`
- `01-git-origin*.jsonl`
- `01-git-evidence.md`
- `02-candidates.jsonl`
- `02-session-evidence.md`
- `04-session-*.chrono.jsonl`
- `04-session-*.err`
- `04-recovery-*.jsonl`
- `05-timeline.jsonl`
- `06-stat.tsv`

Scope notes, recovery decision/index files, segmentation, the report, and optional context-inventory artifacts can be useful pointers, but they do not independently terminate a v3 support chain.

### Report grammar

`REPORT.md` must contain exactly one `### Key Findings & Contradictions` heading and one `### Gaps in the Record` heading. Until the next level-three heading, every nonempty line is a top-level bullet containing a backtick-quoted finding ID. Prose, tables, sub-bullets, and internal blank lines do not belong inside those two ledger sections. Gaps appear only in the gap section. Required ledger rows must appear exactly once in the appropriate section.

Empty sections use the exact bullets `- No findings.` and `- No gaps.`. The report must also contain at least one inline-code citation to a staged artifact, for example `02-session-evidence.md:18`; an ordinary Markdown link or unquoted file name does not satisfy the report-citation check.

Artifact citations use in-bundle names with optional physical line numbers. Paths outside the run, context inventory paths, and narrative references that do not resolve to staged artifacts are not accepted as bundle evidence.

## Receipt

`forensic-tool.json` binds declared inputs, source hashes, consumed tool hashes, and managed mechanical artifacts. It protects against silently reusing a run after source or producer drift. Git identity, when available, is descriptive; consumed file hashes are the exact producer binding.

A materialized receipt also binds the inputs used for regenerated outputs. Analyst-owned files remain editable and are not falsely claimed by the receipt.

## Publication transaction

Materialization occurs in a sibling stage. Publication checks the prior snapshot, records pending state, moves prior managed files into rollback storage, installs new files, and installs the receipt last. Handled failure restores prior bytes. A surviving pending marker blocks reuse until the interrupted state is resolved.

## Context inventory

A context inventory archives source bytes and indexes normalized topology. Its validation covers manifest shape, artifact hashes, source identities, parent relationships, response candidates, and bounded views. Live original correspondence is an optional separate check because frozen evidence remains meaningful after an original path moves.

## Interleaving

Interleaving results are derived views over one validated ancestor path or response-parent cut. Dispatch, acknowledgement, terminal evidence, notification, retrieval, and steering are separate facts. Unknown or absent evidence remains explicit.

## Compatibility rule

Consumers should test the exact contract they consume. A release version change does not imply every contract changed, and a contract version change requires explicit consumer review even if the release remains in the same major line.
