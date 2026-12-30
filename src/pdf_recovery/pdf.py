"""PDF encryption-dictionary extraction."""

from __future__ import annotations

from pathlib import Path

from pypdf import PdfReader


def read_encryption_dict(pdf_path: Path):
    """Return (o_value, u_value, permissions, id1, key_length_bits, revision).

    Reads the /Encrypt dictionary via pypdf's security handler. Requires the
    PDF to be encrypted with the Standard handler (/Filter /Standard).
    """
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
