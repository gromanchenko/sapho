"""A shared reader and exclusive writer lock for trial evidence."""

from __future__ import annotations

import os
from collections.abc import Iterator, Sequence
from contextlib import ExitStack, contextmanager
from pathlib import Path

from ..errors import SaphoError


@contextmanager
def trial_lock(out: Path, *, create: bool = True, shared: bool = False) -> Iterator[None]:
    """Lock the trial directory for a coherent read or an exclusive write."""
    try:
        import fcntl
    except ImportError as exc:
        raise SaphoError("accessing trial evidence requires POSIX directory locking") from exc
    if create:
        out.mkdir(parents=True, exist_ok=True)
    fd = os.open(out, os.O_RDONLY | os.O_DIRECTORY)
    try:
        try:
            fcntl.flock(fd, (fcntl.LOCK_SH if shared else fcntl.LOCK_EX) | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            message = (
                "the trial directory is already locked"
                if shared
                else "a trial is already running or being read in this directory"
            )
            raise SaphoError(message) from exc
        except OSError as exc:
            raise SaphoError("cannot acquire the trial directory lock") from exc
        # A forced sheet replacement can move a directory after open and before flock.
        if not os.path.samestat(os.fstat(fd), out.stat()):
            raise SaphoError("the trial directory changed during lock acquisition")
        yield
    finally:
        os.close(fd)


@contextmanager
def capture_parent_lock(directory: Path, *, shared: bool, held_roots: Sequence[Path]) -> Iterator[None]:
    """Lock the parent because import replaces the capture directory's inode."""
    parent = directory.resolve().parent
    if parent in held_roots:
        yield
    else:
        with trial_lock(parent, create=False, shared=shared):
            yield


def evidence_root(trial_file: Path) -> Path:
    """Resolve the evidence lock from the trial's bound layout."""
    from .capture import codex_events_root
    from .trial import load_trial

    try:
        if trial_file.is_symlink() or not trial_file.is_file():
            raise SaphoError(f"expected a regular trial record: {trial_file}")
        text = trial_file.read_text(encoding="utf-8")
    except UnicodeError as exc:
        raise SaphoError(f"{trial_file.name} must be a UTF-8 text file") from exc
    except OSError as exc:
        raise SaphoError(f"cannot read trial record: {trial_file}") from exc
    trial = load_trial(text, trial_file.name)
    return codex_events_root(trial_file.parent, trial.binding).resolve()


@contextmanager
def evidence_locks(trial_files: Sequence[Path], *, shared: bool, locked_root: Path | None = None) -> Iterator[None]:
    """Hold all evidence roots for a single operation, sharing the caller's writer lock inside a wrapper run."""
    roots = tuple(evidence_root(path) for path in trial_files)
    with ExitStack() as stack:
        for root in sorted(set(roots)):
            if locked_root is None or root != locked_root.resolve():
                stack.enter_context(trial_lock(root, create=False, shared=shared))
        if tuple(evidence_root(path) for path in trial_files) != roots:
            raise SaphoError("the trial evidence layout changed during lock acquisition")
        yield
