---
name: forensic-reconstruction
description: Reconstruct a bounded event from Git history, Pi session records, and filesystem corroboration. Use for incident audit, unexpected automated changes, or agent-work chronology. Produces a schema-validated timeline, findings, contradictions, and gaps.
license: Apache-2.0
compatibility: Pi-compatible skill; Python 3.11+; Git CLI; standard-library-only runtime.
disable-model-invocation: true
---

# Forensic Reconstruction

Reconstruct what happened from durable evidence. Produce a run under `~/forensic-runs/`; treat the reconstruction as unfinished until the completion gate passes.

## Scope and collection

Set the exact `SUBJECT`, ISO-8601 start `SINCE`, optional end `UNTIL` (default collection time), Git-resolvable `REPOS`, and optional `SEARCH_ROOTS` and `SESSION_ROOTS`. Search roots default to the repositories; session roots default to the process user's canonical Pi session directory. Preserve the caller's target pointer or label verbatim with `--target`; it records intent and does not select or resolve a session.

Resolve the consumed skill directory using `FORENSIC_RECONSTRUCTION_SKILL_DIR`, defaulting to `~/.pi/agent/skills/forensic-reconstruction`. Set `SKILL_DIR` in every shell call, and `RUN` whenever the command uses it; shell state does not persist between tool calls. `~` is the process user's home, not a guarantee about an operator-facing repository. If more than one directory named `forensic-runs` exists, set `FORENSIC_RUNS_ROOT` to the intended absolute root and verify it before collection. The consumed run is the exact path passed to `--run`. Use a new run directory for each collection. Substitute the investigation's actual scope and window:

```bash
SKILL_DIR="${FORENSIC_RECONSTRUCTION_SKILL_DIR:-$HOME/.pi/agent/skills/forensic-reconstruction}"
RUN="${FORENSIC_RUNS_ROOT:-$HOME/forensic-runs}/2026-04-18-example-audit"
python3 "$SKILL_DIR/forensic_reconstruction.py" collect \
  --run "$RUN" \
  --subject 'example-service deployment audit' \
  --target 'example-service deployment audit' \
  --since '2026-04-18T09:00:00Z' \
  --until '2026-04-18T10:00:00Z' \
  --repo "$HOME/work/example-repository" \
  --session-root "$HOME/.pi/agent/sessions"
```

Repeat `--repo`, `--search-root`, and `--session-root` as needed. `collect` resolves repository roots, collects windowed Git history and unbounded origin history, discovers exact-subject candidates, and writes scope/provenance and evidence indexes. It creates an empty exclusion collection and leaves findings, segmentation, and the report for the analyst. Its `READY_FOR_CANDIDATE_DISPOSITION` result is a stage boundary, not completion.

Treat repositories, session logs, and external evidence as read-only. Do not collect directly from an active session file that may still be changing; stop the writer or make a stable, read-only evidence copy first. The tool writes beneath `RUN` and uses sibling staging, lock, and rollback paths for publication. Collection refuses an existing run. Preserve `forensic-tool.json`: it records tool hashes, declared inputs, generated artifacts, and every candidate's source hash. Source drift requires a new collection from stable evidence; do not rewrite hashes to pass the gate.

## Evidence authority

Use Git commits for committed chronology; session emissions for in-place edits, calls, results, and model activity; file timestamps only as corroborators; and related repositories only when included in scope. Plans, handoffs, issue prose, and agent summaries are claims to test. Current checkout observations in `03-analysis-checkouts.txt` cannot establish a historical session branch.

Keep `00-scope-and-method.md`, `01-git-evidence.md`, and `02-session-evidence.md` as bounded indexes with source pointers. They do not replace the machine evidence. An empty collection is not a missing artifact. Record a no-match result as a gap when no other evidence supplies the event.

### Caller selection and session evidence (`REACH-FOR-GROUND`)

Discovery matches literal subject bytes; containment is not identity. An exact raw `session_info.name` value supports a human-label claim. The same text in prose, tool arguments, or another reconstruction establishes only containment. Keep human labels separate from structural `session_id` and `conversation_root_id`.

Read a candidate's raw metadata with the implemented tool, then use the returned entry ID for exact readback when needed:

```bash
SKILL_DIR="${FORENSIC_RECONSTRUCTION_SKILL_DIR:-$HOME/.pi/agent/skills/forensic-reconstruction}"
python3 "$SKILL_DIR/forensic_reconstruction.py" context inspect-source \
  --source /absolute/candidate-session.jsonl --limit 20
```

The result includes exact recorded labels and physical source lines. `--entry ENTRY_ID` returns one raw record. These are analyst evidence, not reconstructed model input. Views have explicit row and byte bounds; use `--offset`, `--limit`, or `--max-bytes` when needed.

Do not choose a target by modification time, candidate order, or chronology summaries. Count distinct matching candidate sessions: zero is a gap; more than one is an ambiguity. Repeated identical `session_info.name` records within one session are repeated evidence for that candidate, not additional candidates. The v3 forensic schema has no target-role field: record the analyst determination and raw evidence pointer in `02-session-evidence.md`, and in `07-findings.tsv` when material to the report.

This distinction does not narrow collection. Select every supported exact-subject candidate by default. Exclude only through a structured, evidence-backed disposition.

## Candidate disposition and materialization

Keep `03-excluded-candidates.txt` as JSONL. Do not truncate it on rerun. Each exclusion names one candidate path, a nonempty reason, and resolvable staged evidence including an independent `02-session-evidence.md` citation:

```json
{"schema_version":1,"path":"/absolute/session.jsonl","reason":"evidence-backed exclusion reason","evidence":["02-session-evidence.md:12"]}
```

After reviewing candidates and recording any exclusions, materialize the mechanical evidence:

```bash
SKILL_DIR="${FORENSIC_RECONSTRUCTION_SKILL_DIR:-$HOME/.pi/agent/skills/forensic-reconstruction}"
RUN="${FORENSIC_RUNS_ROOT:-$HOME/forensic-runs}/2026-04-18-example-audit"
python3 "$SKILL_DIR/forensic_reconstruction.py" materialize --run "$RUN"
```

The command invokes the existing partition, walker, recovery, and merge implementations. It stages all selected-session chronologies/error sidecars, recovery decisions/diagnostics/index, merged timeline, and file-stat corroborators before publication. Selected and excluded paths remain disjoint and cover the candidate collection in its original order. `READY_FOR_ANALYSIS` does not certify findings or complete the report.

Pi sessions are trees keyed by stable `id` and `parentId`; file order is not chronology. Every selected session is walked with `--all-leaves`. One legacy conversation root supplies both compatibility identities. A modern isolated session envelope supplies `session_id`; its separate conversation root supplies `conversation_root_id`. Do not fabricate envelopes or infer historical branches from the current checkout.

A selected session owns its chronology/error pair and recovery decision. One session's diagnostics cannot discharge another's requirement. Inspect schema-defined nested child histories or separately recorded child sessions according to the recorded extension version. Do not merge child details into parent-visible context or infer delivery from a transcript pointer.

### Recovery and reruns

Machine triggers come from the existing recovery analyzer: raw `context_edit` or `recovery_rewrite`, canonical repeated-continuation fingerprints, recorded context-overflow/provider errors, and missing tool results. Preserve the machine fields and every decision row. Add analyst triggers only as sorted, unique canonical JSON strings in `03-recovery-decisions.tsv`, then rerun `materialize`; it derives the decision and exact diagnostic mapping while preserving those triggers.

A session is `required` when either trigger collection is nonempty. Removing a selected session with analyst triggers requires explicit reconciliation of that analyst state. Do not delete its decision row to clear the requirement. Changes to generated evidence, tool code, or candidate source bytes are refused; use a new run for a new collection. Analyst narratives, findings, segmentation, report, and exclusions are preserved.

Before attributing repeated behavior to a model, inspect raw topology, physical lines, edit targets, call/result linkage, stop/error metadata, usage, and child histories. `usage.cacheRead` is a measurement, not proof of replay. Call an event compaction only when its raw type is `compaction`.

## Analyst decisions and report

Write `07-findings.tsv` with this exact header:

```text
finding_id	kind	severity	report_surface	statement	evidence_pointer	supports	notes
```

Give each row a stable unique ID matching `[A-Z][A-Z0-9]*-[a-z][a-z0-9-]*`, a kind (`finding`, `gap`, `contradiction`, `observation`, or `corroborator`), severity, and `required`, `optional`, or `internal` report surface. Cite staged evidence. Encode `supports` as a sorted-unique JSON array: edges point from evidence rows to the synthesis they support. Chains may pass through intermediate ledger rows, but every leaf must terminate in accepted staged evidence. Use `-` for empty notes.

Terminal evidence for a leaf is limited to `01-git-window.jsonl`, `01-git-origin*.jsonl`, `01-git-evidence.md`, `02-candidates.jsonl`, `02-session-evidence.md`, `04-session-*.chrono.jsonl`, `04-session-*.err`, `04-recovery-*.jsonl`, `05-timeline.jsonl`, or `06-stat.tsv`. Scope notes, recovery decision/index tables, segmentation, the report itself, and optional context-inventory artifacts do not independently terminate a v3 support chain.

Record unrecovered author, branch, model, provider, result, or target identity as a gap. Do not infer it. Create `segments.json` and `segments.md` for every selected structural session identity. Choose `single_region` or `segmented`; regions are nonempty, pairwise disjoint, and cover every unique chronology entry exactly once. Recovery events are inspection signals, not automatic semantic boundaries.

When subagent behavior is in scope, enumerate calls within human-delimited turns, pair calls and results, distinguish handoff/alternation/iteration/parallel fan-out, locate human interventions, and separate parent decisions from delegated claims and mutations.

Write `REPORT.md` with scope, sources, chronological events in UTC and `America/Denver`, findings/contradictions, gaps, conclusion, and residual uncertainty. Include the exact headings `### Key Findings & Contradictions` and `### Gaps in the Record`. End each ledger section with another level-three heading; use `### Conclusion` after the gaps, because the existing parser recognizes only the next `### ` heading as a section boundary. Within those two ledger sections, every nonempty line must be a top-level `- ` bullet containing a backtick-quoted finding ID and statement; do not place prose, tables, sub-bullets, or internal blank lines there. Surface each required ledger row in the appropriate section. For genuinely empty sections, use exactly:

```text
- No findings.
- No gaps.
```

Cite existing in-bundle artifacts and physical lines where supplied. `REPORT.md` must contain at least one inline-code staged-artifact citation such as `02-session-evidence.md:18`; ordinary Markdown links or unquoted names do not satisfy the report-citation gate. Reproduce verbatim evidence in code fences; summaries remain summaries. Update the run's `README.md` with scope, window, repositories, and primary report/evidence paths.

## Completion and optional context inventory (`GATE-AXES`)

Inspect readiness and run the final gate after all analyst artifacts exist:

```bash
SKILL_DIR="${FORENSIC_RECONSTRUCTION_SKILL_DIR:-$HOME/.pi/agent/skills/forensic-reconstruction}"
RUN="${FORENSIC_RUNS_ROOT:-$HOME/forensic-runs}/2026-04-18-example-audit"
python3 "$SKILL_DIR/forensic_reconstruction.py" status --run "$RUN" --json &&
python3 "$SKILL_DIR/forensic_reconstruction.py" validate --run "$RUN"
```

The original `run_bundle_schema.json` v3 and `validate_run_bundle.py` remain the completion authority for the bundle-schema axis. The wrapper additionally checks its receipt and interrupted-publication marker. `status` reports these axes separately. A zero exit does not prove a finding true or resolve a caller-supplied target label. Return the conclusion, durable `REPORT.md` pointer, residual uncertainty, and unchecked axes.

When the investigation also needs response-parent cuts, create the optional raw context inventory after the forensic gate:

```bash
SKILL_DIR="${FORENSIC_RECONSTRUCTION_SKILL_DIR:-$HOME/.pi/agent/skills/forensic-reconstruction}"
RUN="${FORENSIC_RUNS_ROOT:-$HOME/forensic-runs}/2026-04-18-example-audit"
python3 "$SKILL_DIR/forensic_reconstruction.py" context reconstruct \
  --forensic-run "$RUN" --output "$RUN/context" &&
python3 "$SKILL_DIR/forensic_reconstruction.py" context validate --run "$RUN/context"
```

This certifies only `T0_RAW_GRAPH`: frozen raw bytes, topology, physical pointers, and recorded response candidates with branch-correct parent cuts. It does not claim that those records reached a model. Explicitly selected, already-grounded sources can instead use repeated `--session PATH`. `context show` and `context diff` inspect bounded raw ancestry; they do not reconstruct runtime conversation transformations. Frozen evidence remains valid when originals move; `context validate --check-originals` separately checks live correspondence.

For subagent interleaving, inspect recorded episodes from the frozen inventory:

```bash
SKILL_DIR="${FORENSIC_RECONSTRUCTION_SKILL_DIR:-$HOME/.pi/agent/skills/forensic-reconstruction}"
RUN="${FORENSIC_RUNS_ROOT:-$HOME/forensic-runs}/2026-04-18-example-audit"
python3 "$SKILL_DIR/forensic_reconstruction.py" context interleaving \
  --run "$RUN/context" --view episodes --limit 5
```

With multiple sources, supply `--source SOURCE_ID`. With multiple conversation leaves, choose `--leaf ENTRY_ID` or `--continuation RESPONSE_CANDIDATE_ID`; the latter stops before that response. Use `--view queries`, `observations`, `user_roles`, or `gaps` for the other bounded views. Do not flatten branches to obtain a convenient terminal status.

Keep dispatch request, start ACK, terminal record, notification, retrieval, and steering receipt separate. Bind a notification by its dispatch call ID when present. Keep notifications without that ID unbound, even if only one earlier ACK is recorded; treat unknown status values as gaps. Use the [status contract](docs/architecture.md#status-normalization) for supported protocol mappings. The tool reports user-role rows after ACK and before each recorded boundary; neither prose style nor repeated text certifies or disproves human authorship. Missing terminal evidence is censored at the selected cut, not declared running at EOF. A terminal status does not certify task success; a steering receipt does not establish child receipt or application.

T1 conversation reconstruction requires a grounded consumed runtime and parity with its actual context-building semantics. T2/T3 additionally require preserved request surfaces/wire evidence. Leave unavailable axes unperformed. Context artifacts have their own contract and do not silently become terminal evidence under the v3 findings schema.

## Tool list

`forensic_reconstruction.py` is the unified entry point. `collect`, `materialize`, `status`, and `validate` orchestrate the existing pipeline. `git`, `discover`, `partition`, `walk`, `recovery`, and `merge` forward original primitive arguments unchanged. `context` adds `reconstruct`, `inspect-source`, `show`, `diff`, `interleaving`, and `validate`.

Read `README.md` for operator entry points and `docs/architecture.md` for dependency rules, artifact contracts, and gate axes. The original script CLIs remain supported; their metadata is the catalog authority. Run `python3 tools/generate_script_catalog.py --check` after editing this skill.

<!-- BEGIN GENERATED FORENSIC SCRIPT PIPELINE -->
| Stage | Command | When | Purpose | Produces |
|---|---|---|---|---|
| Git chronology | `scripts/collect_git.py` | Every run | Collect structured windowed and origin Git evidence atomically. | `01-git-window.jsonl`<br>`01-git-origin*.jsonl` |
| Session discovery | `scripts/discover_sessions.py` | Every run | Find supported Pi sessions containing the exact subject. | `02-candidates.jsonl` |
| Candidate partition | `scripts/partition_candidates.py` | After session discovery | Select every discovered session except structured evidence-backed exclusions. | `03-selected-sessions.txt`<br>`03-excluded-candidates.txt` |
| Session chronology | `scripts/walk_session.py` | Each selected session | Validate the session tree and emit authoritative all-leaves chronology. | `04-session-*.chrono.jsonl`<br>`04-session-*.err` |
| Recovery decision | `scripts/recovery_analysis.py` | Every run | Derive conservative per-session recovery triggers and decisions. | `03-recovery-decisions.tsv` |
| Timeline merge | `scripts/merge_timeline.py` | Every run | Validate, normalize, and chronologically merge staged evidence. | `05-timeline.jsonl` |
| Bundle validation | `scripts/validate_run_bundle.py` | Final gate | Fail closed unless the complete reconstruction bundle satisfies the schema. | `validated run bundle` |
<!-- END GENERATED FORENSIC SCRIPT PIPELINE -->
