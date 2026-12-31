"""Pytest configuration: add src to path and provide an encrypted test PDF fixture.

The fixture PDF is generated fresh (into pytest's baseline temp dir) so the
crypto/search integration tests are self-contained and do not skip on a fresh
clone. The previous gitignored fixture under ``files-to-process/`` is kept out
of the repository intentionally.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from pypdf import PdfWriter

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

# Known user password embedded in the generated fixture PDF.
KNOWN_PASSWORD = b"AKHPC1856B"
OWNER_PASSWORD = "OWNER12345"


@pytest.fixture(scope="session")
def pdf_path(tmp_path_factory):
    """Return a path to an encrypted PDF whose user password is KNOWN_PASSWORD."""
    base = tmp_path_factory.getbasetemp() / "fixtures"
    base.mkdir(parents=True, exist_ok=True)
    path = base / "test_user_password.pdf"
    if not path.exists():
        writer = PdfWriter()
        writer.add_blank_page(width=72, height=72)
        writer.encrypt(KNOWN_PASSWORD.decode("ascii"), owner_password=OWNER_PASSWORD)
        with open(path, "wb") as handle:
            writer.write(handle)
    return path


@pytest.fixture
def encryption(pdf_path):
    """Return ``(o_value, u_value, permissions, id1, key_length_bits, revision)``."""
    from pdf_recovery.pdf import read_encryption_dict

    return read_encryption_dict(pdf_path)
