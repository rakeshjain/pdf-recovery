"""Tests for the PDF Standard Security Handler crypto module."""

from pathlib import Path

import pytest

from pdf_recovery.crypto import (
    _PADDING,
    _pad_to_32,
    _rc4,
    compute_user_password_value,
    derive_key,
    verify_user_password,
)

PDF_PATH = Path("files-to-process/131_AKHXXXXX6B_Q2_2026-27.pdf")
KNOWN_PASSWORD = b"AKHPC1856B"


def _read_encryption_dict():
    from pdf_recovery.pdf import read_encryption_dict

    if not PDF_PATH.exists():
        pytest.skip(f"test PDF not found: {PDF_PATH}")
    return read_encryption_dict(PDF_PATH)


def test_padding_constant_matches_pypdf():
    """The PDF padding string must match pypdf's _PADDING exactly."""
    import pypdf._encryption as enc

    assert bytes(_PADDING) == enc._PADDING


def test_pad_to_32_truncates_and_extends():
    short = b"abc"
    padded = _pad_to_32(short)
    assert len(padded) == 32  # noqa: PLR2004  # _pad_to_32 pads to the mandated 32-byte PDF padding
    assert padded[:3] == b"abc"

    long_data = bytes(range(50))
    truncated = _pad_to_32(long_data)
    assert len(truncated) == 32  # noqa: PLR2004  # _pad_to_32 truncates to the mandated 32-byte PDF padding
    assert truncated == long_data[:32]


def test_rc4_is_symmetric():
    key = b"secret"
    data = b"Hello, world!"
    assert _rc4(key, _rc4(key, data)) == data


def test_derive_key_against_test_pdf():
    o_value, _u_value, permissions, id1, key_length_bits, revision = _read_encryption_dict()
    key = derive_key(KNOWN_PASSWORD, o_value, permissions, id1, key_length_bits, revision)
    assert len(key) == key_length_bits // 8


def test_verify_known_password_matches():
    o_value, u_value, permissions, id1, key_length_bits, revision = _read_encryption_dict()
    assert (
        verify_user_password(
            KNOWN_PASSWORD, o_value, u_value, permissions, id1, key_length_bits, revision
        )
        is True
    )


def test_verify_wrong_password_rejected():
    o_value, u_value, permissions, id1, key_length_bits, revision = _read_encryption_dict()
    assert (
        verify_user_password(
            b"WRONGPASS11", o_value, u_value, permissions, id1, key_length_bits, revision
        )
        is False
    )


def test_compute_user_password_value_revision2():
    key = b"\x00" * 5  # revision 2 keys are always 5 bytes
    result = compute_user_password_value(key, revision=2, id1=b"\x00" * 16)
    assert len(result) == 32  # noqa: PLR2004  # revision-2 /U value is 32 bytes per Algorithm 4
