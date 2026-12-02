# Architecture

## System shape

The repository root is simultaneously the project root and the Pi skill directory. `SKILL.md` owns the executable forensic methodology. `forensic_reconstruction.py` is the unified script-first command. It delegates to two bounded implementation areas:

- `forensic_tool/` orchestrates collection, materialization, status, publication, and receipt integrity.
- `context_inventory/` creates and inspects optional frozen raw context inventories.

The original operational programs remain in `scripts/`. Their embedded metadata is the source for the generated catalog at the end of `SKILL.md`.

## Dependency direction

`forensic_reconstruction.py` may import both implementation areas. `forensic_tool.pipeline` reaches primitive behavior through `forensic_tool.legacy`, preserving the existing script and schema authority. Context model operations are separated from source adapters and filesystem bundle operations.

The runtime uses only the Python standard library. Git evidence collection invokes the local `git` executable. No component requires a package manager, network service, daemon, telemetry endpoint, or upload target.

## Resource and write boundaries

Repository resources are resolved from `__file__`, never from the caller's current working directory. The unified CLI, primitive scripts, schemas, and version file therefore work from a direct checkout, a release archive, or a symlinked skill root.

Normal runtime writes only to caller-selected run or context-output paths and temporary sibling transaction paths. It must not write generated state, caches, lock files, or run evidence into the installation root. The developer-only catalog generator may update `SKILL.md` when explicitly invoked with `--write`.

## Forensic pipeline

Collection establishes scope, reads Git and session evidence, and emits a receipt-backed run that stops at candidate disposition. Materialization partitions candidates, walks selected session trees, analyzes recovery signals, merges a timeline, and publishes staged mechanical outputs. Analyst-owned findings, segmentation, and report files remain outside mechanical ownership.

Publication uses sibling staging, a lock, a durable pending marker, and rollback data. The receipt is installed last. Interrupted or conflicting publication fails closed rather than presenting a partially updated run as complete.

## Gate axes

The final command keeps independent questions separate:

1. Bundle schema axis: does the run satisfy schema version 3?
2. Receipt axis: do managed artifacts, inputs, and producer hashes match receipt version 1?
3. Publication axis: is there no interrupted-publication marker?
4. Semantic axis: has an analyst actually grounded findings and gaps?
5. Model-visibility axis: does available evidence establish what reached a model?

A zero process exit on one axis does not answer the others. `status` reports readiness; `validate` enforces the completed bundle and receipt gates.

## Context inventory

The optional context inventory freezes selected source bytes and records topology, physical pointers, response candidates, and bounded ancestry. Its contract is `T0_RAW_GRAPH`, context inventory schema version 1. It does not claim runtime context reconstruction.

Recorded interleaving analysis has its own schema version 2. It describes parent-log observations such as dispatches, acknowledgements, terminal records, notifications, retrievals, steering receipts, and user-role records. It does not prove human authorship, model visibility, child receipt, or successful child work.

## Status normalization

Recorded protocol statuses are normalized into explicit terminal and nonterminal vocabularies. Unknown values remain gaps. A terminal record means that the source recorded a disposition; it does not certify task success. Absence of terminal evidence at a selected cut is censored evidence, not proof that work is still running.

## Contract versions

`forensic_reconstruction.py --version` reports the release version and each independent machine contract:

- bundle schema 3;
- receipt schema 1;
- context inventory schema 1;
- interleaving schema 2;
- script metadata schema 1.

Contract changes require focused tests, documentation, and migration analysis rather than an assumption that the release version alone describes compatibility.
