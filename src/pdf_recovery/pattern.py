"""Pattern generation for ^[A-Z]{3}[ABCFGHLJPT][A-Z][0-9]{4}[A-Z]$.

10 characters: 3 uppercase letters · one of `ABCFGHLJPT` · 1 uppercase letter ·
4 digits · 1 uppercase letter ≈ 1.19 trillion candidates.
"""

from typing import Optional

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
