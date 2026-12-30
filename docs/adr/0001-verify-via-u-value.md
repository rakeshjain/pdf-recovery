# ADR-0001: Verify passwords via the stored /U value using PDF Standard Security Handler AlgV4

## Status
Accepted

## Context
To confirm a candidate PDF user password we need an oracle that says "correct" or "incorrect" without fully decrypting the document. The PDF Standard Security Handler stores /U (user password value) derived from the password. Per pypdf's authoritative AlgV4 implementation (ISO 32000-1):

For revision 2:
- key = MD5(pad(password, 32) || /O || P_as_uint32_LE || ID[0])[0:keylen]
- /U_expected = RC4_encrypt(key, _PADDING)   (32 bytes)
- match = /U_expected == /U_stored

## Decision
Verify each candidate by recomputing /U and comparing to the stored /U value.

## Consequences
- **Positive:** One MD5 + one RC4 per candidate; no stream/filter/ASCII85/Flate parsing needed; byte-compare of /U is cryptographically strong confirmation.
- **Negative:** Relies on /U being present and correctly written (the standard mandates /U for standard security). Revision >= 3 adds a 50-iteration MD5 key-stretching loop; implemented but slower.
- **Alternative rejected:** Full stream decryption is more general but far more complex and slower per candidate. /U verification is sufficient and standard-mandated.

## Crypto constants used
- PDF padding string: 28 BF 4E 5E 4E 75 8A 41 64 00 4E 56 FF FA 01 08 2E 2E 00 B6 D0 68 3E 80 2F 0C A9 FE 64 53 69 7A
