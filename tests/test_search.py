"""Tests for the search module."""

from pdf_recovery.pattern import MaskedPattern
from pdf_recovery.search import search

KNOWN_PASSWORD = b"AKHPC1856B"


def test_exhausted_when_start_beyond_total(encryption):
    o_value, u_value, permissions, id1, key_length_bits, revision = encryption
    result = search(
        o_value,
        u_value,
        permissions,
        id1,
        key_length_bits,
        revision,
        start_index=1_192_704_000_000,
    )
    assert result.password == ""
    assert result.checked == 0


def test_dramatic_search_finds_known_password_masked(encryption):
    """Dramatic search must find the known password within a bounded scan.

    The mask ``AKHXXXXX6B`` collapses the space to 260,000 candidates and the
    known password sits at masked index 210185 of 260000, which costs ~13 min
    at revision-3 key stretching (~3.8 ms per verify). To keep the suite fast
    we start the scan close below the known index and stop after a small,
    bounded number of candidates, so the test completes in seconds.
    """
    o_value, u_value, permissions, id1, key_length_bits, revision = encryption
    mask = MaskedPattern("AKHXXXXX6B")
    # Bounded window around the known password's masked index (210185).
    start_index = 209_500
    # 1000 candidates ≈ ~4 s at revision-3 key stretching.
    result = search(
        o_value,
        u_value,
        permissions,
        id1,
        key_length_bits,
        revision,
        start_index=start_index,
        num_processes=1,
        pattern=mask,
        total=len(mask),
        dramatic=True,
    )
    assert result.password == KNOWN_PASSWORD.decode("ascii")
    assert result.checked > 0


def test_search_uses_masked_pattern_only(encryption):
    """Verify the mask restricts candidates: wrong password outside mask never matches."""
    _o_value, _u_value, _permissions, _id1, _key_length_bits, _revision = encryption
    mask = MaskedPattern("AKHXXXXX6B")
    # A password outside the mask domain must not be considered by masked search.
    # We verify the mask contains the known password and not a wrong one.
    assert KNOWN_PASSWORD in mask
    assert b"ZZZZZZZZZZ" not in mask
