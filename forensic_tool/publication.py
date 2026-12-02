"""Staged publication and cooperating-writer exclusion for forensic runs.

The receipt is installed last. A durable pending marker makes an interrupted
multi-file publication incomplete. Handled publication errors restore prior
files; a failed rollback retains the marker and backup for operator recovery.
This is not a claim of atomic visibility to readers that bypass this boundary.
"""
from __future__ import annotations

import fcntl
import os
import shutil
import tempfile
from contextlib import contextmanager
from pathlib import Path

from .legacy import ToolError
from .receipt import RECEIPT, artifact, digest, json_text

PENDING = ".forensic-tool-pending.json"


def sync_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


@contextmanager
def locked(run: Path):
    """Exclude another cooperating operation, even before the run directory exists.

    Closing the descriptor releases the lock. Keep its path so callers continue
    locking the same inode; unlinking it would allow overlapping lock holders.
    """
    path = run.parent / f".{run.name}.forensic-tool.lock"
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise ToolError(f"RUN_BUSY: {run}") from exc
        yield
    finally:
        os.close(fd)


def check_pending(run: Path) -> None:
    """Block reuse of a run whose prior publication needs operator recovery."""
    if (run / PENDING).exists() or (run / PENDING).is_symlink():
        raise ToolError(f"PUBLICATION_INTERRUPTED: inspect {run / PENDING} and its retained backup before continuing")


def file_hashes(run: Path) -> dict[str, str]:
    """Snapshot top-level files, including analyst work, for the publication guard."""
    result = {}
    for path in sorted(run.iterdir()):
        if path.is_symlink():
            raise ToolError(f"ARTIFACT_BOUNDARY: symlink {path.name}")
        if path.is_file():
            result[path.name] = digest(path)
    return result


def publish(run: Path, stage: Path, names: set[str], stale: set[str],
            before: dict[str, str]) -> None:
    """Install a validated generation while the caller holds ``locked(run)``.

    The caller owns the stage and selects managed replacements/deletions. This
    function owns the pending marker and rollback backup. It checks for changes
    since ``before``; it does not validate stage semantics or lock outside editors.
    """
    if file_hashes(run) != before:
        raise ToolError("RUN_CHANGED: files changed during materialization; no staged output published")
    names = set(names) | {RECEIPT}
    changed = names | stale
    for name in changed:
        artifact(run, name)
    backup = Path(tempfile.mkdtemp(prefix=f".{run.name}.rollback-", dir=run.parent))
    marker = run / PENDING
    marker_text = json_text({"schema_version": 1, "backup": str(backup),
                            "stage": str(stage), "files": sorted(changed)})
    applied: list[str] = []
    retain_backup = False
    try:
        # Make recovery bytes durable before a marker can point to them.
        for name in changed:
            if (run / name).is_file():
                shutil.copy2(run / name, backup / name)
                with (backup / name).open("rb") as handle:
                    os.fsync(handle.fileno())
        sync_directory(backup)
        sync_directory(run.parent)
        for name in names:
            with (stage / name).open("rb") as handle:
                os.fsync(handle.fileno())
        try:
            # An abrupt stop after any replacement must leave the run incomplete.
            with marker.open("x", encoding="utf-8") as handle:
                handle.write(marker_text)
                handle.flush()
                os.fsync(handle.fileno())
            sync_directory(run)
            # Record intent before mutation: an interrupted operation may have applied.
            for name in sorted(stale):
                applied.append(name)
                (run / name).unlink(missing_ok=True)
            # Publish the new hashes last; the marker still blocks premature reuse.
            for name in sorted(names - {RECEIPT}) + [RECEIPT]:
                applied.append(name)
                os.replace(stage / name, run / name)
            sync_directory(run)
        except BaseException:
            try:
                # Restore replaced/deleted files and remove newly introduced files.
                for name in reversed(applied):
                    previous = backup / name
                    if previous.is_file():
                        # Preserve recovery bytes until marker cleanup is durable.
                        fd, restore_name = tempfile.mkstemp(prefix=".restore-", dir=backup)
                        os.close(fd)
                        restore = Path(restore_name)
                        shutil.copy2(previous, restore)
                        with restore.open("rb") as handle:
                            os.fsync(handle.fileno())
                        os.replace(restore, run / name)
                    else:
                        (run / name).unlink(missing_ok=True)
                sync_directory(run)
            except BaseException as rollback_error:
                # Keep both the marker and its backup when restoration is incomplete.
                retain_backup = True
                raise ToolError(f"PUBLICATION_ROLLBACK_FAILED: backup={backup}; {rollback_error}") from rollback_error
            raise
        finally:
            if not retain_backup:
                try:
                    marker.unlink(missing_ok=True)
                    sync_directory(run)
                except OSError as cleanup_error:
                    # Unlink success is not durable until the run-directory sync.
                    # Keep recovery bytes even if the marker is currently absent.
                    retain_backup = True
                    try:
                        with marker.open("w", encoding="utf-8") as handle:
                            handle.write(marker_text)
                            handle.flush()
                            os.fsync(handle.fileno())
                        sync_directory(run)
                    except OSError:
                        pass  # The original cleanup failure remains authoritative.
                    raise ToolError(f"PUBLICATION_CLEANUP_FAILED: backup={backup}; {cleanup_error}") from cleanup_error
    finally:
        if not retain_backup:
            shutil.rmtree(backup)
