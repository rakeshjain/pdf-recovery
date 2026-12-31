"""PDF Standard Security Handler crypto (Algorithm 4 / Algorithm 6, ISO 32000-1).

Verification (per pypdf's AlgV4, authoritative implementation):

    key      = MD5(pad(password, 32) || /O || P_as_uint32_LE || ID[0])[0:keylen]
    /U_expected = RC4_encrypt(key, _PADDING)     # revision 2 -> 32 bytes
    match    = /U_expected == /U_stored

Only ONE MD5 + one RC4 call per candidate.
"""

from __future__ import annotations

import hashlib
import struct

# Standard PDF padding string (32 bytes), ISO 32000-1 §7.6.
_PADDING = (
    b"\x28\xbf\x4e\x5e\x4e\x75\x8a\x41\x64\x00\x4e\x56\xff\xfa\x01\x08"
    b"\x2e\x2e\x00\xb6\xd0\x68\x3e\x80\x2f\x0c\xa9\xfe\x64\x53\x69\x7a"
)


def _pad_to_32(data: bytes) -> bytes:
    """Pad or truncate ``data`` to exactly 32 bytes with the PDF padding."""
    if len(data) >= 32:  # noqa: PLR2004  # PDF padding length is mandated 32 bytes (ISO 32000-1)
        return data[:32]
    return data + _PADDING[: 32 - len(data)]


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


def derive_key(  # noqa: PLR0913,PLR0917  # PDF Standard Security Handler signature (6 inputs)
    candidate: bytes,
    o_value: bytes,
    permissions: int,
    id1: bytes,
    key_length_bits: int,
    revision: int,
) -> bytes:
    """Derive the PDF encryption key for a candidate user password.

    Algorithm 2 (Computing an encryption key) from ISO 32000-1:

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
    if revision >= 3:  # noqa: PLR2004  # ISO 32000-1 revision threshold for key-stretching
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
    if revision <= 2:  # noqa: PLR2004  # ISO 32000-1 revision threshold for AlgV4 path
        return _rc4(key, _PADDING)
    u_hash = hashlib.md5(_PADDING)
    u_hash.update(id1)
    u_expected = _rc4(key, u_hash.digest())
    for i in range(1, 20):
        rc4_key = bytes(x ^ i for x in key)
        u_expected = _rc4(rc4_key, u_expected)
    return _pad_to_32(u_expected)


def verify_user_password(  # noqa: PLR0913,PLR0917  # PDF Standard Security Handler signature (7 inputs)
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
    if revision >= 3:  # noqa: PLR2004  # ISO 32000-1 revision threshold for key-stretching
        return u_expected[:16] == u_value[:16]
    return u_expected == u_value
