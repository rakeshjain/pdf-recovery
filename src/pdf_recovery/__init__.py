"""PDF password recovery tool.

Brute-forces a PDF user password against the pattern
``^[A-Z]{3}[ABCFGHLJPT][A-Z][0-9]{4}[A-Z]$`` by verifying each candidate
against the encrypted document's stored ``/U`` value using the PDF Standard
Security Handler (Algorithm 4 / Algorithm 6, revision 2).

Verification (per pypdf's AlgV4, authoritative implementation of ISO 32000-1):

    key      = MD5(pad(password, 32) || /O || P_as_uint32_LE || ID[0])[0:keylen]
    /U_expected = RC4_encrypt(key, _PADDING)     # revision 2 -> 32 bytes
    match    = /U_expected == /U_stored

Only ONE MD5 + one RC4 call per candidate, so the search is fast.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import multiprocessing as mp
import os
import struct
import sys
import time
from pathlib import Path
from typing import Optional

from pypdf import PdfReader

# ---------------------------------------------------------------------------
# Pattern generator: ^[A-Z]{3}[ABCFGHLJPT][A-Z][0-9]{4}[A-Z]$
# ---------------------------------------------------------------------------

LETTERS = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
MIDDLE_SET = b"ABCFGHLJPT"          # 10 allowed chars at position 3
DIGITS = b"0123456789"

CANDIDATE_LEN = 10

# Field sizes in order.
_F_LETTERS3 = 26 ** 3          # positions 0-2
_F_MIDDLE = 10                 # position 3
_F_LETTER = 26                 # position 4
_F_DIGITS4 = 10 ** 4           # positions 5-8
_F_LETTER_LAST = 26            # position 9

TOTAL_CANDIDATES = (
    _F_LETTERS3 * _F_MIDDLE * _F_LETTER * _F_DIGITS4 * _F_LETTER_LAST
)  # = 1_192_704_000_000


def build_candidate(i0: int, i1: int, i2: int, i3: int, i4: int) -> bytes:
    """Build the candidate password from five field indices."""
    out = bytearray(CANDIDATE_LEN)
    out[0] = LETTERS[(i0 // (26 * 26)) % 26]
    out[1] = LETTERS[(i0 // 26) % 26]
    out[2] = LETTERS[i0 % 26]
    out[3] = MIDDLE_SET[i1]
    out[4] = LETTERS[i2]
    out[5] = DIGITS[(i3 // 1000) % 10]
    out[6] = DIGITS[(i3 // 100) % 10]
    out[7] = DIGITS[(i3 // 10) % 10]
    out[8] = DIGITS[i3 % 10]
    out[9] = LETTERS[i4]
    return bytes(out)


def index_to_candidate(index: int) -> Optional[bytes]:
    """Convert a 0-based index into the candidate at that position.

    Returns ``None`` if ``index >= TOTAL_CANDIDATES``.
    """
    if index < 0 or index >= TOTAL_CANDIDATES:
        return None
    rem = index
    i4 = rem % _F_LETTER_LAST
    rem //= _F_LETTER_LAST
    i3 = rem % _F_DIGITS4
    rem //= _F_DIGITS4
    i2 = rem % _F_LETTER
    rem //= _F_LETTER
    i1 = rem % _F_MIDDLE
    rem //= _F_MIDDLE
    i0 = rem
    return build_candidate(i0, i1, i2, i3, i4)


def candidate_to_index(candidate: bytes) -> Optional[int]:
    """Inverse of :func:`index_to_candidate`; returns ``None`` if invalid."""
    if len(candidate) != CANDIDATE_LEN:
        return None
    try:
        i0 = (
            (candidate[0] - 65) * 26 * 26
            + (candidate[1] - 65) * 26
            + (candidate[2] - 65)
        )
        i1 = MIDDLE_SET.index(candidate[3])
        i2 = candidate[4] - 65
        i3 = (
            (candidate[5] - 48) * 1000
            + (candidate[6] - 48) * 100
            + (candidate[7] - 48) * 10
            + (candidate[8] - 48)
        )
        i4 = candidate[9] - 65
    except (ValueError, IndexError):
        return None
    index = i0
    index = index * _F_MIDDLE + i1
    index = index * _F_LETTER + i2
    index = index * _F_DIGITS4 + i3
    index = index * _F_LETTER_LAST + i4
    return index


def matches_pattern(text: str) -> bool:
    """Return True iff ``text`` exactly matches the pattern."""
    if len(text) != CANDIDATE_LEN:
        return False
    b = text.encode("ascii", errors="ignore")
    for i in range(3):
        if b[i] not in LETTERS:
            return False
    if b[3] not in MIDDLE_SET:
        return False
    if b[4] not in LETTERS:
        return False
    for i in range(5, 9):
        if b[i] not in DIGITS:
            return False
    if b[9] not in LETTERS:
        return False
    return True


# ---------------------------------------------------------------------------
# Masked pattern enumeration (partial password memory)
# ---------------------------------------------------------------------------
#
# A mask is a 10-character string where each char is either:
#   - a concrete letter/digit that must appear at that position, or
#   - 'X' meaning "any value allowed by the master pattern at this position".
#
# Example: "AKHXXXXX6B" -> positions 0,1,2 fixed to A,K,H; positions 3-7 free;
#          position 8 fixed to digit 6; position 9 fixed to letter B.
# The search space collapses from ~1.19 trillion to the product of the free
# domains (for AKHXXXXX6B: 10*26*1000 = 260,000).

_MASK_DOMAINS = (
    LETTERS, LETTERS, LETTERS,   # positions 0-2: letters
    MIDDLE_SET,                   # position 3: middle set
    LETTERS,                      # position 4: letter
    DIGITS, DIGITS, DIGITS, DIGITS,  # positions 5-8: digits
    LETTERS,                      # position 9: letter
)


class MaskedPattern:
    """Enumerate candidates matching both the master pattern and a user mask."""

    def __init__(self, mask: str):
        if len(mask) != CANDIDATE_LEN:
            raise ValueError(f"mask must be {CANDIDATE_LEN} characters, got {len(mask)}")
        self.mask = mask
        self.fixed: list[Optional[int]] = []   # fixed byte value or None
        self.domains: list[bytes] = []          # allowed bytes per position
        self.free_counts: list[int] = []        # domain size per position (1 if fixed)
        for pos, ch in enumerate(mask):
            domain = _MASK_DOMAINS[pos]
            ch_byte = ch.encode("ascii")
            if ch == "X":
                self.fixed.append(None)
                self.domains.append(domain)
                self.free_counts.append(len(domain))
            else:
                if ch_byte not in domain:
                    raise ValueError(
                        f"mask char {ch!r} at position {pos} not allowed by pattern "
                        f"(allowed: {domain!r})"
                    )
                self.fixed.append(ch_byte[0])
                self.domains.append(bytes([ch_byte[0]]))
                self.free_counts.append(1)
        self.total = 1
        for c in self.free_counts:
            self.total *= c

    def __len__(self) -> int:
        return self.total

    def candidate_at(self, index: int) -> Optional[bytes]:
        """Return the masked candidate at ``index`` (0-based), or None if out of range."""
        if index < 0 or index >= self.total:
            return None
        out = bytearray(CANDIDATE_LEN)
        rem = index
        # Mixed-radix over free positions only, from least-significant (pos 9) up.
        for pos in range(CANDIDATE_LEN - 1, -1, -1):
            domain = self.domains[pos]
            base = len(domain)
            out[pos] = domain[rem % base]
            rem //= base
        return bytes(out)

    def index_of(self, candidate: bytes) -> Optional[int]:
        """Inverse of :func:`candidate_at`; returns None if not in masked space."""
        if len(candidate) != CANDIDATE_LEN:
            return None
        index = 0
        mult = 1
        for pos in range(CANDIDATE_LEN - 1, -1, -1):
            domain = self.domains[pos]
            base = len(domain)
            try:
                digit = domain.index(candidate[pos])
            except ValueError:
                return None
            index += digit * mult
            mult *= base
        return index

    def __contains__(self, candidate: bytes) -> bool:
        return self.index_of(candidate) is not None


# ---------------------------------------------------------------------------
# PDF Standard Security Handler crypto (revision 2)
# ---------------------------------------------------------------------------

# Standard PDF padding string (32 bytes), ISO 32000-1 §7.6.
_PADDING = (
    b"\x28\xbf\x4e\x5e\x4e\x75\x8a\x41\x64\x00\x4e\x56\xff\xfa\x01\x08"
    b"\x2e\x2e\x00\xb6\xd0\x68\x3e\x80\x2f\x0c\xa9\xfe\x64\x53\x69\x7a"
)


def _pad_to_32(data: bytes) -> bytes:
    """Pad or truncate ``data`` to exactly 32 bytes with the PDF padding."""
    if len(data) >= 32:
        return data[:32]
    return data + _PADDING[: 32 - len(data)]


# ---------------------------------------------------------------------------
# RC4 (ARC4) stream cipher — implemented here so we do not rely on pypdf's
# private ``_crypt_providers`` module.
# ---------------------------------------------------------------------------


def _rc4(key: bytes, data: bytes) -> bytes:
    """RC4 encrypt/decrypt ``data`` with ``key`` (symmetric)."""
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 0xFF
        S[i], S[j] = S[j], S[i]
    i = j = 0
    out = bytearray()
    for byte in data:
        i = (i + 1) & 0xFF
        j = (j + S[i]) & 0xFF
        S[i], S[j] = S[j], S[i]
        out.append(byte ^ S[(S[i] + S[j]) & 0xFF])
    return bytes(out)


def derive_key(
    candidate: bytes,
    o_value: bytes,
    permissions: int,
    id1: bytes,
    key_length_bits: int,
    revision: int,
) -> bytes:
    """Derive the PDF encryption key for a candidate user password.

    Algorithm 2 (Computing an encryption key) from ISO 32000-1, as implemented
    in pypdf's ``AlgV4.compute_key``:

        key = MD5(pad(candidate,32) || /O || P(uint32 LE) || ID[0])[0:keylen]

    For revision >= 3 the digest is re-hashed 50 more times
    (key-stretching), each time using the first ``keylen`` bytes of the
    previous output.
    """
    a = _pad_to_32(candidate)
    h = hashlib.md5(a)
    h.update(o_value)
    h.update(struct.pack("<I", permissions & 0xFFFFFFFF))
    h.update(id1)
    digest = h.digest()
    keylen = key_length_bits // 8
    if revision >= 3:
        for _ in range(50):
            digest = hashlib.md5(digest[:keylen]).digest()
    return digest[:keylen]


def compute_user_password_value(key: bytes, revision: int, id1: bytes) -> bytes:
    """Compute the expected ``/U`` value from an encryption key.

    Algorithm 4 (revision <= 2): /U = RC4_encrypt(key, _PADDING).

    Algorithm 5 (revision >= 3):
        u_hash = MD5(_PADDING || ID[0])
        /U_expected = RC4_encrypt(key, u_hash)
        repeat 19 times: /U_expected = RC4_encrypt(key XOR i, /U_expected)
        /U = pad(/U_expected, 32)
    """
    if revision <= 2:
        return _rc4(key, _PADDING)
    u_hash = hashlib.md5(_PADDING)
    u_hash.update(id1)
    u_expected = _rc4(key, u_hash.digest())
    for i in range(1, 20):
        rc4_key = bytes(x ^ i for x in key)
        u_expected = _rc4(rc4_key, u_expected)
    return _pad_to_32(u_expected)


def verify_user_password(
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
# PDF encryption-dictionary extraction
# ---------------------------------------------------------------------------


def read_encryption_dict(pdf_path: Path):
    """Return (o_value, u_value, permissions, id1, key_length_bits, revision)."""
    reader = PdfReader(str(pdf_path))
    if reader.is_encrypted:
        security = reader._encryption
        if security is None:
            raise ValueError("PDF is marked encrypted but has no security handler")
        o_value = bytes(security.values.owner_password_value)
        u_value = bytes(security.values.user_password_value)
        permissions = security.permissions
        id1 = security.id1_entry
        key_length_bits = security.key_size
        revision = security.revision
        return o_value, u_value, permissions, id1, key_length_bits, revision
    raise ValueError("PDF is not encrypted")


# ---------------------------------------------------------------------------
# Parallel search with checkpoint / resume
# ---------------------------------------------------------------------------


def _candidate_at(pattern, index: int) -> Optional[bytes]:
    """Return the candidate at ``index`` within the given pattern space."""
    if pattern is None:
        return index_to_candidate(index)
    return pattern.candidate_at(index)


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


class SearchResult:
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
        status = f"FOUND: {password} in {self._fmt_elapsed(elapsed)}" if found else f"exhausted in {self._fmt_elapsed(elapsed)}"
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
# Parallel search with checkpoint / resume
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
    MaskedPattern (size given by ``total``). Each worker scans a contiguous
    ``chunk_size`` index range. Progress is checkpointed to ``checkpoint_path``
    after each chunk so an interrupted run can resume.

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
        (c_start, c_end, o_value, u_value, permissions, id1,
         key_length_bits, revision, pattern, total)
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
                    i for i, (cs, ce) in enumerate(boundaries)
                    if cs <= match_index < ce
                )
                checked_before = sum(
                    ce - cs for (cs, ce) in boundaries[:chunk_idx]
                ) + (match_index - boundaries[chunk_idx][0]) + 1
                found = SearchResult(
                    match_candidate.decode("ascii"), match_index, checked_before,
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


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pdf-recovery",
        description="Recover a PDF user password by brute-forcing a known pattern.",
    )
    parser.add_argument("pdf", type=Path, help="Path to the encrypted PDF file")
    parser.add_argument(
        "--checkpoint",
        type=Path,
        default=None,
        help="Checkpoint file for resume (default: <pdf>.checkpoint.json)",
    )
    parser.add_argument(
        "--no-checkpoint",
        action="store_true",
        help="Start fresh and ignore any existing checkpoint",
    )
    parser.add_argument(
        "-t",
        "--threads",
        type=int,
        default=None,
        help="Number of worker processes (default: all CPUs)",
    )
    parser.add_argument(
        "--mask",
        type=str,
        default=None,
        help="Partial password mask (10 chars, X = unknown), e.g. AKHXXXXX6B",
    )
    parser.add_argument(
        "--dramatic",
        action="store_true",
        help="Show every candidate tried in an in-place progress bar (single-threaded, stops on match)",
    )
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    pdf_path: Path = args.pdf
    if not pdf_path.exists():
        print(f"error: PDF not found: {pdf_path}", file=sys.stderr)
        return 1

    try:
        o_value, u_value, permissions, id1, key_length_bits, revision = read_encryption_dict(
            pdf_path
        )
    except Exception as exc:  # noqa: BLE001
        print(f"error: could not read encryption dictionary: {exc}", file=sys.stderr)
        return 1

    print(
        f"encryption: revision={revision} key_length={key_length_bits} bits "
        f"permissions={permissions}",
        file=sys.stderr,
    )

    pattern = None
    total = TOTAL_CANDIDATES
    if args.mask is not None:
        pattern = MaskedPattern(args.mask)
        total = len(pattern)
        print(
            f"mask: {args.mask}  ->  {total:,} candidates in masked search space",
            file=sys.stderr,
        )
    else:
        print(f"search space: {TOTAL_CANDIDATES:,} candidates", file=sys.stderr)

    checkpoint_path = args.checkpoint
    if checkpoint_path is None:
        checkpoint_path = pdf_path.with_suffix(pdf_path.suffix + ".checkpoint.json")

    start_index = 0
    if not args.no_checkpoint:
        saved = _read_checkpoint(checkpoint_path)
        if saved is not None:
            start_index = saved
            print(f"resuming from checkpoint index {start_index:,}", file=sys.stderr)

    result = search(
        o_value,
        u_value,
        permissions,
        id1,
        key_length_bits,
        revision,
        start_index=start_index,
        num_processes=args.threads,
        checkpoint_path=checkpoint_path,
        pattern=pattern,
        total=total,
        dramatic=args.dramatic,
    )

    if result.password:
        print("\n=== PASSWORD FOUND ===", file=sys.stderr)
        print(f"password: {result.password}", file=sys.stderr)
        print(f"index: {result.index}", file=sys.stderr)
        print(f"checked: {result.checked:,}", file=sys.stderr)
        print(f"time: {result.elapsed:.3f}s", file=sys.stderr)
        print(result.password)  # machine-parseable answer on stdout
        # Remove checkpoint on success.
        try:
            if checkpoint_path.exists():
                checkpoint_path.unlink()
        except OSError:
            pass
        return 0

    print(f"\nsearch exhausted: {result.checked:,} candidates checked, no match", file=sys.stderr)
    print(f"time: {result.elapsed:.3f}s", file=sys.stderr)
    print("error: password not found in the pattern search space", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
