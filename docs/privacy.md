# Privacy and evidence handling

Forensic inputs can contain source code, prompts, model output, user prose, repository history, local paths, account names, identifiers, and credentials. Treat every input and generated run as sensitive until reviewed.

## Before collection

- Define the narrowest useful time window and repository scope.
- Stop writers or make stable, read-only copies of active session files.
- Use an output directory with permissions appropriate for the investigation.
- Confirm that the operator is authorized to inspect every selected source.
- Avoid collecting unrelated home-directory or workspace trees.

## During analysis

The tool is local and does not upload evidence. It reads caller-selected repositories and files, invokes the local Git executable, and writes to the selected output area plus sibling transaction paths.

Do not assume that generated JSON, TSV, Markdown, or error sidecars are safe to share. Derived files can reproduce raw paths, labels, content, commit metadata, and source pointers.

## Publication and support

Never publish a real run bundle as a test fixture. Build reproductions from temporary directories and synthetic records. Before sharing a diagnostic, remove or replace:

- credentials and secrets;
- personal or organization-specific names;
- local absolute paths and environment details;
- session and conversation identifiers;
- repository remotes and branch names;
- hashes, sizes, timestamps, and physical maps that identify a specimen;
- issue, review, or commit references tied to nonpublic work.

Redaction can damage evidentiary meaning. Keep an original under appropriate controls and label any sanitized derivative as a derivative rather than as the authoritative record.

## Retention

Choose retention and deletion rules before collection. Runs may have copies in staging, rollback, backup, shell history, terminal logs, editor history, or external backup systems. Verify those locations when disposal is required.

## Validation boundary

A valid bundle is structurally complete; it is not automatically declassified. Validation does not determine whether evidence may be disclosed, whether a person authored a user-role record, or whether a recorded history reached a model.
