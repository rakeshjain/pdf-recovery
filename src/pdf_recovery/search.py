"""Parallel search with checkpoint / resume and dramatic in-place progress."""

from __future__ import annotations

import json
import multiprocessing as mp
import sys
import time
from pathlib import Path
from typing import ClassVar

from pdf_recovery.crypto import (
    compute_user_password_value,
    derive_key,
)
from pdf_recovery.pattern import (
    TOTAL_CANDIDATES,
    MaskedPattern,
    index_to_candidate,
)

# ---------------------------------------------------------------------------
# ANSI color support
# ---------------------------------------------------------------------------

# Suggested palette:
#   bar fill      : green
#   percent       : yellow
#   count / rate  : cyan
#   timer         : magenta
#   candidate     : white bold
#   FOUND         : bright green bold
#   exhausted     : red


class Color:
    """ANSI SGR color codes.  All codes resolve to empty strings when
    color is disabled, so call sites can interpolate them unconditionally."""

    _CODES: ClassVar[dict[str, str]] = {
        "reset": "\033[0m",
        "bold": "\033[1m",
        "black": "\033[30m",
        "red": "\033[31m",
        "green": "\033[32m",
        "yellow": "\033[33m",
        "blue": "\033[34m",
        "magenta": "\033[35m",
        "cyan": "\033[36m",
        "white": "\033[37m",
        "bright_green": "\033[92m",
        "bright_red": "\033[91m",
    }

    def __init__(self, enabled: bool):
        self.enabled = enabled

    def __getattr__(self, name: str) -> str:
        if not self.enabled:
            return ""
        return self._CODES.get(name, "")


def colorize(text: str, color: str, enabled: bool) -> str:
    """Wrap ``text`` in an ANSI color code when color is enabled."""
    if not enabled:
        return text
    return f"{color}{text}{Color._CODES['reset']}"


# ---------------------------------------------------------------------------
# Verification helper
# ---------------------------------------------------------------------------


def _verify_candidate(  # noqa: PLR0913,PLR0917  # mirrors derive_key/verify_user_password signature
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
    if revision >= 3:  # noqa: PLR2004  # ISO 32000-1 revision threshold for /U comparison
        return u_expected[:16] == u_value[:16]
    return u_expected == u_value


# ---------------------------------------------------------------------------
# Candidate accessor
# ---------------------------------------------------------------------------


def _candidate_at(pattern: MaskedPattern | None, index: int) -> bytes | None:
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
        _total,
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

    __slots__ = ("checked", "elapsed", "index", "password")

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

    def __init__(self, total: int, width: int = 44, color: Color | None = None):
        self.total = max(1, total)
        self.width = width
        self.start = time.time()
        self.checked = 0
        self.current = ""
        self.isatty = sys.stderr.isatty()
        self.color = color or Color(False)
        self._last_render = 0.0

    def update(self, checked: int, current: bytes | None = None) -> None:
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
            f"\r[{colorize('#' * self.width, self.color.green, self.color.enabled)}] 100% | "
            f"{colorize(f'{self.checked:,}', self.color.cyan, self.color.enabled)}/"
            f"{colorize(f'{self.total:,}', self.color.cyan, self.color.enabled)} | "
            f"{colorize(f'{rate:,.0f}', self.color.cyan, self.color.enabled)} cand/s | "
            f"{status}"
        )
        if found:
            line = line.replace(
                "FOUND:",
                colorize("FOUND:", self.color.bright_green + self.color.bold, self.color.enabled),
            )
        else:
            line = line.replace(
                "exhausted", colorize("exhausted", self.color.bright_red, self.color.enabled)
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
        bar = colorize("#" * filled, self.color.green, self.color.enabled) + "-" * (
            self.width - filled
        )
        current_show = self.current[: self.width - 2] if self.current else ""
        line = (
            f"\r[{bar}] "
            f"{colorize(f'{percent:3d}%', self.color.yellow, self.color.enabled)} | "
            f"{colorize(f'{self.checked:,}', self.color.cyan, self.color.enabled)}/"
            f"{colorize(f'{self.total:,}', self.color.cyan, self.color.enabled)} | "
            f"{colorize(f'{rate:,.0f}', self.color.cyan, self.color.enabled)} cand/s | "
            f"{colorize(self._fmt_elapsed(elapsed), self.color.magenta, self.color.enabled)} | "
            f"trying: {colorize(current_show, self.color.white + self.color.bold, self.color.enabled)}"
        )
        sys.stderr.write(line)
        sys.stderr.flush()


# ---------------------------------------------------------------------------
# Search entry points
# ---------------------------------------------------------------------------


def search(  # noqa: PLR0913,PLR0917  # entry-point signature carries all PDF encryption fields
    o_value: bytes,
    u_value: bytes,
    permissions: int,
    id1: bytes,
    key_length_bits: int,
    revision: int,
    start_index: int = 0,
    num_processes: int | None = None,
    checkpoint_path: Path | None = None,
    chunk_size: int = 2_000_000,
    pattern: MaskedPattern | None = None,
    total: int | None = None,
    dramatic: bool = False,
    color: Color | None = None,
) -> SearchResult:
    """Parallel brute-force search over [start_index, end).

    ``pattern`` may be None (full space, size TOTAL_CANDIDATES) or a
    MaskedPattern (size given by ``total``). Work is distributed across
    worker processes; the pool stops as soon as any worker finds a match.

    When ``dramatic`` is True the search runs single-threaded with an in-place
    terminal progress bar that shows every candidate being tried, stopping the
    instant a match is found.

    ``color`` is an optional :class:`Color` instance; when not supplied,
    color is auto-detected from stderr being a TTY.
    """
    if num_processes is None:
        num_processes = max(1, mp.cpu_count())
    end_index = total if total is not None else TOTAL_CANDIDATES
    if pattern is None and total is None:
        total = TOTAL_CANDIDATES
    if start_index >= end_index:
        return SearchResult("", start_index, 0)

    total_remaining = end_index - start_index
    color = color or Color(sys.stderr.isatty())

    total = total if total is not None else TOTAL_CANDIDATES

    # Dramatic mode: single-threaded, every candidate shown in-place.
    if dramatic:
        return _search_dramatic(
            o_value,
            u_value,
            permissions,
            id1,
            key_length_bits,
            revision,
            start_index,
            end_index,
            pattern,
            total,
            checkpoint_path,
            color,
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
    found: SearchResult | None = None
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
                    i for i, (cs, ce) in enumerate(boundaries) if cs <= match_index < ce
                )
                checked_before = (
                    sum(ce - cs for (cs, ce) in boundaries[:chunk_idx])
                    + (match_index - boundaries[chunk_idx][0])
                    + 1
                )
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


def _search_dramatic(  # noqa: PLR0913,PLR0917  # mirrors search() signature for single-threaded path
    o_value: bytes,
    u_value: bytes,
    permissions: int,
    id1: bytes,
    key_length_bits: int,
    revision: int,
    start_index: int,
    end_index: int,
    pattern: MaskedPattern | None,
    total: int,
    checkpoint_path: Path | None,
    color: Color,
) -> SearchResult:
    """Single-threaded dramatic search: shows each candidate tried in-place."""
    display = ProgressDisplay(total, color=color)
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


def _read_checkpoint(path: Path) -> int | None:
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text())
        return int(data.get("next_index", 0))
    except Exception:
        return None
