# Architecture — pdf-recovery

Local PDF user-password recovery tool. Brute-forces a PDF open (user) password
against a known pattern by verifying each candidate against the encrypted
document's stored ``/U`` value, using the PDF Standard Security Handler
(Algorithm 4 / Algorithm 6, ISO 32000-1).

## Problem and solution

A PDF encrypted with the Standard handler (``/Filter /Standard``) stores the
user password indirectly as the ``/U`` value in its ``/Encrypt`` dictionary.
Given a candidate password, the handler derives an encryption key (MD5-based,
with optional key-stretching) and computes an expected ``/U``. If that expected
value matches the stored ``/U`` byte-for-byte, the candidate is the correct
user password. This tool enumerates candidates matching a known 10-character
pattern and verifies each one against ``/U`` until a match is found — no stream
or filter parsing is required.

## Context and scope

- **In scope:** recover the user (open) password of a locally held, Standard-encrypted PDF when the password follows a known pattern.
- **Out of scope:** owner-password recovery, restriction removal, stream decryption, network or cloud operation, password cracking without a pattern.

The pattern is ``^[A-Z]{3}[ABCFGHLJPT][A-Z][0-9]{4}[A-Z]$`` — 10 characters:
three uppercase letters, one of ``ABCFGHLJPT``, one uppercase letter, four
digits, one uppercase letter — roughly 1.19 trillion candidates. A partial
password can be supplied as a 10-character mask (``X`` = unknown).

## Components

| File | Responsibility |
|------|----------------|
| ``src/pdf_recovery/__init__.py`` | Public API re-exports and the ``main()`` entry point. |
| ``src/pdf_recovery/cli.py`` | Argument parser (``build_parser``) and CLI ``main``. Reads the encryption dict, resolves checkpoint/mask/color, runs ``search``, prints the answer to stdout and progress to stderr. |
| ``src/pdf_recovery/crypto.py`` | PDF Standard Security Handler: ``_PADDING``, ``_pad_to_32``, ``_rc4``, ``derive_key``, ``compute_user_password_value``, ``verify_user_password``. One MD5 (+50 re-hashes for revision >= 3) + one RC4 per candidate. |
| ``src/pdf_recovery/pdf.py`` | ``read_encryption_dict`` — extracts ``/O``, ``/U``, ``/P``, ``/R``, ``/V``, ``/Length``, ``/ID`` from the PDF via pypdf. |
| ``src/pdf_recovery/pattern.py`` | Pattern generator: ``LETTERS``, ``MIDDLE_SET``, ``DIGITS``, ``CANDIDATE_LEN``, ``TOTAL_CANDIDATES``, ``build_candidate``, ``index_to_candidate``, ``candidate_to_index``, ``matches_pattern``, ``MaskedPattern``. Mixed-radix index<->candidate mapping for the full space and for masked sub-spaces. |
| ``src/pdf_recovery/search.py`` | ``SearchResult``, ``ProgressDisplay``, ``search`` (parallel multiprocessing with checkpoint/resume), ``_search_dramatic`` (single-threaded in-place progress bar), checkpoint helpers. |

## Data flow

1. CLI reads the PDF encryption dictionary via ``read_encryption_dict``.
2. Optionally resumes from a checkpoint index (``<pdf>.checkpoint.json``).
3. ``search`` distributes index ranges across worker processes. Each worker:
   - maps an index to a candidate (full space or masked space),
   - derives the key and computes the expected ``/U``,
   - compares to the stored ``/U``.
4. The pool stops as soon as any worker finds a match (``imap_unordered``).
5. On success the password is printed to stdout (machine-parseable) and the
   checkpoint is removed. On exhaustion a non-zero exit code is returned.

## Verification (per candidate)

- ``key = MD5(pad(password,32) || /O || P(uint32 LE) || ID[0])[0:keylen]``
- revision >= 3: re-hash 50 more times (key stretching)
- ``/U_expected = RC4(key, PADDING)``; revision >= 3 adds 19 RC4 iterations
- match = ``/U_expected == /U_stored``

## Trust boundaries and failure paths

- The tool is local and offline; it never sends the PDF, password, or derived
  values anywhere. The only dependency is ``pypdf`` (pinned in ``uv.lock``).
- Relies on ``/U`` being present and correctly written (standard-mandated for
  Standard security). If the PDF is not encrypted or uses a non-Standard
  handler, the CLI reports an error and exits non-zero.
- Revision >= 3 key-stretching (~50 MD5 re-hashes per candidate) makes a full
  space scan infeasible (~millennia); a mask is essential for practical use.
- Checkpoint/resume is best-effort: a corrupted checkpoint file is ignored and
  the search restarts from index 0.

## Tradeoffs

- ``/U`` verification is one MD5 + one RC4 per candidate — fast per candidate,
  but the full pattern space (~1.19 trillion) is too large to exhaust without a
  mask. Full stream decryption is more general but far more complex and slower
  per candidate; it was rejected (see ADR-0001).
- Parallel search uses multiprocessing (CPU-bound crypto), not threads, to
  avoid the GIL. Dramatic mode is single-threaded because the in-place progress
  bar must show every candidate in order.
