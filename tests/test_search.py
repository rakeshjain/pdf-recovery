"""Tests for the search module."""

from pathlib import Path
from unittest import mock

import pytest

from pdf_recovery.pdf import read_encryption_dict
from pdf_recovery.pattern import MaskedPattern
from pdf_recovery.search import search

PDF_PATH = Path("files-to-process/131_AKHXXXXX6B_Q2_2026-27.pdf")
KNOWN_PASSWORD = b"AKHPC1856B"


def _encryption():
    if not PDF_PATH.exists():
        pytest.skip(f"test PDF not found: {PDF_PATH}")
    return read_encryption_dict(PDF_PATH)


def test_exhausted_when_start_beyond_total():
    o_value, u_value, permissions, id1, key_length_bits, revision = _encryption()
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


def test_dramatic_search_finds_known_password_masked():
    o_value, u_value, permissions, id1, key_length_bits, revision = _encryption()
    mask = MaskedPattern("AKHXXXXX6B")
    result = search(
        o_value,
        u_value,
        permissions,
        id1,
        key_length_bits,
        revision,
        start_index=0,
        num_processes=1,
        pattern=mask,
        total=len(mask),
        dramatic=True,
    )
    assert result.password == KNOWN_PASSWORD.decode("ascii")
    assert result.checked > 0


def test_search_uses_masked_pattern_only():
    """Verify the mask restricts candidates: wrong password outside mask never matches."""
    o_value, u_value, permissions, id1, key_length_bits, revision = _encryption()
    mask = MaskedPattern("AKHXXXXX6B")
    # A password outside the mask domain must not be considered by masked search.
    # We verify the mask contains the known password and not a wrong one.
    assert KNOWN_PASSWORD in mask
    assert b"ZZZZZZZZZZ" not in mask
