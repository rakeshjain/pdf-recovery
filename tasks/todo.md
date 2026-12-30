# PDF Password Recovery — TODO

## Goal
Local Python program that accepts a PDF and brute-forces the user password against pattern `^[A-Z]{3}[ABCFGHLJPT][A-Z][0-9]{4}[A-Z]$`.

## Search space
26³ × 10 × 26 × 10⁴ × 26 ≈ 1.19 trillion candidates — parallel search + progress + resume required.

## Verification (per pypdf AlgV4, revision 2 / standard security)
key = MD5(pad(pw,32) || /O || P-le32 || id1)[0:keylen]; /U = RC4_encrypt(key, _PADDING); compare full /U.

## Steps
- [x] Scaffold Python project (uv), add pypdf
- [x] Write GLOSSARY.md + ADR (domain-modeling skill)
- [x] Extract /Encrypt dict fields (/O, /U, /P, /R, /V, /Length, /ID) via pypdf
- [x] Implement PDF standard security handler verification (AlgV4) + RC4
- [x] Password pattern generator matching the regex + index<->candidate mapping
- [x] Parallel search (multiprocessing) with progress reporting and resume/checkpoint
- [x] CLI entry point (pdf-recovery script)
- [x] Generate a test encrypted PDF with qpdf/pypdf with known password; verify tool finds it
- [x] README usage docs; conventional-commit + PR per git workflow
