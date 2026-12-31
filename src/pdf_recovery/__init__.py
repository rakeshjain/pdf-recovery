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

from pdf_recovery.cli import build_parser, main
from pdf_recovery.crypto import (
    _PADDING,
    _pad_to_32,
    _rc4,
    compute_user_password_value,
    derive_key,
    verify_user_password,
)
from pdf_recovery.pattern import (
    CANDIDATE_LEN,
    DIGITS,
    LETTERS,
    MIDDLE_SET,
    TOTAL_CANDIDATES,
    MaskedPattern,
    build_candidate,
    candidate_to_index,
    index_to_candidate,
    matches_pattern,
)
from pdf_recovery.pdf import read_encryption_dict
from pdf_recovery.search import (
    ProgressDisplay,
    SearchResult,
    _candidate_at,
    _search_dramatic,
    _verify_candidate,
    search,
)

__all__ = [
    "CANDIDATE_LEN",
    "DIGITS",
    "LETTERS",
    "MIDDLE_SET",
    "TOTAL_CANDIDATES",
    "_PADDING",
    "MaskedPattern",
    "ProgressDisplay",
    "SearchResult",
    "_candidate_at",
    "_pad_to_32",
    "_rc4",
    "_search_dramatic",
    "_verify_candidate",
    "build_candidate",
    "build_parser",
    "candidate_to_index",
    "compute_user_password_value",
    "derive_key",
    "index_to_candidate",
    "main",
    "matches_pattern",
    "read_encryption_dict",
    "search",
    "verify_user_password",
]
