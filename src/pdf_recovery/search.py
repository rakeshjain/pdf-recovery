"""Parallel search with checkpoint / resume and dramatic in-place progress."""

from __future__ import annotations

import hashlib
import json
import multiprocessing as mp
import sys
import time
from pathlib import Path
from typing import Optional

from pdf_recovery.crypto import (
    compute_user_password_value,
    derive_key,
    verify_user_password,
)
from pdf_recovery.pattern import (
    CANDIDATE_LEN,
    TOTAL_CANDIDATES,
    index_to_candidate,
    MaskedPattern,
)

# ---------------------------------------------------------------------------
# Verification helper
# ---------------------------------------------------------------------------


def _verify_candidate(
    candidate: bytes,
    o_value: bytes,
    u_value: bytes,
    permissions: int,
    id1: bytes,
    key_length_bits: int,
    revision: int,
) -> bool:
    """Return True iff ``candidate`` is the correct user password."""
    try:
        key = derive_key(candidate, o_value, permissions, id1, key_length_bits, revision)
        u_expected = compute_user_password_value(key, revision, id1)
    except Exception:
        return False
    if revision >= 3:
        return u_expected[:16] == u_value[:16]
    return u_expected == u_value


# ---------------------------------------------------------------------------
# Candidate accessor
# ---------------------------------------------------------------------------


def _candidate_at(pattern: Optional[MaskedPattern], index: int) -> Optional[bytes]:
    """Return the candidate at ``index`` within the given pattern space."""
    if pattern is None:
        return index_to_candidate(index)
    return pattern.candidate_at(index)


# ---------------------------------------------------------------------------
# Worker for the process pool
# ---------------------------------------------------------------------------


def _worker_chunk(args):
    """Search a contiguous index range [start, end). Return first match or None.

    ``pattern`` may be None (full space) or a MaskedPattern; ``total`` is the
    size of the space being searched.
    """
    (
        start,
        end,
        o_value,
        u_value,
        permissions,
        id1,
        key_length_bits,
        revision,
        pattern,
        total,
    ) = args
    for index in range(start, end):
        candidate = _candidate_at(pattern, index)
        if candidate is None:
            continue
        if _verify_candidate(
            candidate, o_value, u_value, permissions, id1, key_length_bits, revision
        ):
            return index, candidate
    return None


# ---------------------------------------------------------------------------
# Result type
# ---------------------------------------------------------------------------


class SearchResult:
    """Outcome of a search."""

    __slots__ = ("password", "index", "checked", "elapsed")

    def __init__(self, password: str, index: int, checked: int, elapsed: float = 0.0):
        self.password = password
        self.index = index
        self.checked = checked
        self.elapsed = elapsed


# ---------------------------------------------------------------------------
# Dramatic in-place terminal progress display
# ---------------------------------------------------------------------------


class ProgressDisplay:
    """Renders an in-place terminal progress bar while candidates are tried.

    Each update prints the current candidate being tested, a filled bar,
    percentage, count, rate and elapsed time — all on a single line via
    carriage return so the display updates in place.  When a match is found
    the line is finalized with ``FOUND`` and the process stops.
    """

    def __init__(self, total: int, width: int = 44):
        self.total = max(1, total)
        self.width = width
        self.start = time.time()
        self.checked = 0
        self.current = ""
        self.isatty = sys.stderr.isatty()
        self._last_render = 0.0

    def update(self, checked: int, current: Optional[bytes] = None) -> None:
        """Render one in-place frame showing ``current`` as the candidate under test."""
        self.checked = checked
        if current is not None:
            self.current = current.decode("ascii", errors="replace")
        # Throttle renders to ~60 fps so terminal I/O doesn't dominate.
        now = time.time()
        if now - self._last_render < 1 / 60 and checked < self.total:
            return
        self._last_render = now
        self._render()

    def finish(self, found: bool, password: str = "") -> None:
        """Print the final frame and move to a new line."""
        if not self.isatty:
            return
        elapsed = time.time() - self.start
        rate = self.checked / elapsed if elapsed > 0 else 0.0
        status = (
            f"FOUND: {password} in {self._fmt_elapsed(elapsed)}"
            if found
            else f"exhausted in {self._fmt_elapsed(elapsed)}"
        )
        line = (
            f"\r[{'#' * self.width}] 100% | {self.checked:,}/{self.total:,} "
            f"| {rate:,.0f} cand/s | {status}"
        )
        sys.stderr.write(line + "\n")
        sys.stderr.flush()

    def _fmt_elapsed(self, seconds: float) -> str:
        """Format elapsed seconds as ``MM:SS.mmm`` (minutes, seconds, milliseconds)."""
        minutes = int(seconds // 60)
        secs = int(seconds % 60)
        millis = int((seconds - int(seconds)) * 1000)
        if minutes:
            return f"{minutes}m{secs:02d}.{millis:03d}s"
        return f"{secs}.{millis:03d}s"

    def _render(self) -> None:
        elapsed = time.time() - self.start
        rate = self.checked / elapsed if elapsed > 0 else 0.0
        percent = min(100, self.checked * 100 // self.total)
        filled = int(self.width * percent / 100)
        bar = "#" * filled + "-" * (self.width - filled)
        current_show = self.current[: self.width - 2] if self.current else ""
        line = (
            f"\r[{bar}] {percent:3d}% | {self.checked:,}/{self.total:,} "
            f"| {rate:,.0f} cand/s | {self._fmt_elapsed(elapsed)} | trying: {current_show}"
        )
        sys.stderr.write(line)
        sys.stderr.flush()


# ---------------------------------------------------------------------------
# Search entry points
# ---------------------------------------------------------------------------


def search(
    o_value: bytes,
    u_value: bytes,
    permissions: int,
    id1: bytes,
    key_length_bits: int,
    revision: int,
    start_index: int = 0,
    num_processes: Optional[int] = None,
    checkpoint_path: Optional[Path] = None,
    chunk_size: int = 2_000_000,
    pattern: Optional[MaskedPattern] = None,
    total: Optional[int] = None,
    dramatic: bool = False,
) -> SearchResult:
    """Parallel brute-force search over [start_index, end).

    ``pattern`` may be None (full space, size TOTAL_CANDIDATES) or a
    MaskedPattern (size given by ``total``). Work is distributed across
    worker processes; the pool stops as soon as any worker finds a match.

    When ``dramatic`` is True the search runs single-threaded with an in-place
    terminal progress bar that shows every candidate being tried, stopping the
    instant a match is found.
    """
    if num_processes is None:
        num_processes = max(1, mp.cpu_count())
    end_index = total if total is not None else TOTAL_CANDIDATES
    if pattern is None and total is None:
        total = TOTAL_CANDIDATES
    if start_index >= end_index:
        return SearchResult("", start_index, 0)

    total_remaining = end_index - start_index

    # Dramatic mode: single-threaded, every candidate shown in-place.
    if dramatic:
        return _search_dramatic(
            o_value, u_value, permissions, id1, key_length_bits, revision,
            start_index, end_index, pattern, total, checkpoint_path,
        )

    # Build the list of chunk boundaries.
    boundaries = []
    idx = start_index
    while idx < end_index:
        boundaries.append((idx, min(idx + chunk_size, end_index)))
        idx += chunk_size

    chunk_args = [
        (
            c_start,
            c_end,
            o_value,
            u_value,
            permissions,
            id1,
            key_length_bits,
            revision,
            pattern,
            total,
        )
        for (c_start, c_end) in boundaries
    ]

    start_time = time.time()
    found: Optional[SearchResult] = None
    pool = mp.Pool(processes=num_processes)

    try:
        # Distribute chunks across workers; imap_unordered returns results as
        # soon as any worker finishes, so we can stop the whole pool the moment
        # one worker finds a match.
        for result in pool.imap_unordered(_worker_chunk, chunk_args, chunksize=1):
            if result is not None:
                match_index, match_candidate = result
                # Count candidates examined up to and including the match.
                chunk_idx = next(
                    i
                    for i, (cs, ce) in enumerate(boundaries)
                    if cs <= match_index < ce
                )
                checked_before = sum(
                    ce - cs for (cs, ce) in boundaries[:chunk_idx]
                ) + (match_index - boundaries[chunk_idx][0]) + 1
                found = SearchResult(
                    match_candidate.decode("ascii"),
                    match_index,
                    checked_before,
                    elapsed=time.time() - start_time,
                )
                break
    finally:
        pool.close()
        pool.join()

    print(file=sys.stderr)
    if found is not None:
        return found
    # Nothing matched: every candidate in the range was checked.
    return SearchResult("", total_remaining, total_remaining, elapsed=time.time() - start_time)


def _search_dramatic(
    o_value: bytes,
    u_value: bytes,
    permissions: int,
    id1: bytes,
    key_length_bits: int,
    revision: int,
    start_index: int,
    end_index: int,
    pattern: Optional[MaskedPattern],
    total: int,
    checkpoint_path: Optional[Path],
) -> SearchResult:
    """Single-threaded dramatic search: shows each candidate tried in-place."""
    display = ProgressDisplay(total)
    checked = 0
    found_password = ""
    found_index = -1

    for index in range(start_index, end_index):
        candidate = _candidate_at(pattern, index)
        if candidate is None:
            continue
        checked += 1
        display.update(checked, candidate)

        if _verify_candidate(
            candidate, o_value, u_value, permissions, id1, key_length_bits, revision
        ):
            found_password = candidate.decode("ascii")
            found_index = index
            elapsed = time.time() - display.start
            display.finish(True, found_password)
            # Persist checkpoint up to the match (exclusive) so a resume starts
            # right after the found password if needed.
            if checkpoint_path is not None:
                _write_checkpoint(checkpoint_path, index + 1)
            return SearchResult(found_password, found_index, checked, elapsed=elapsed)

        # Checkpoint periodically so a long dramatic run is resumable.
        if checkpoint_path is not None and checked % 100_000 == 0:
            _write_checkpoint(checkpoint_path, index + 1)

    elapsed = time.time() - display.start
    display.finish(False)
    return SearchResult("", found_index if found_index >= 0 else checked, checked, elapsed=elapsed)


# ---------------------------------------------------------------------------
# Checkpoint helpers
# ---------------------------------------------------------------------------


def _write_checkpoint(path: Path, next_index: int) -> None:
    path.write_text(json.dumps({"next_index": next_index}) + "\n")


def _read_checkpoint(path: Path) -> Optional[int]:
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text())
        return int(data.get("next_index", 0))
    except Exception:
        return None
