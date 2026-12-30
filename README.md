# pdf-recovery

Local PDF user-password recovery tool. Brute-forces a PDF open (user) password
against a known pattern by verifying each candidate against the encrypted
document's stored ``/U`` value, using the PDF Standard Security Handler
(Algorithm 4 / Algorithm 6, ISO 32000-1).

## Pattern

```
^[A-Z]{3}[ABCFGHLJPT][A-Z][0-9]{4}[A-Z]$
```

10 characters: 3 uppercase letters · one of `ABCFGHLJPT` · 1 uppercase letter ·
4 digits · 1 uppercase letter ≈ **1.19 trillion** candidates.

## Partial-password mask

If you remember some characters, pass a 10-character mask where `X` = unknown:

```
--mask ABCXXXXX1B
```

This collapses the space to just 260,000 candidates (10 × 26 × 1000) for that
example. Fixed positions must themselves be valid per the master pattern.

# Dramatic mode

Pass `--dramatic` for a single-threaded run with an in-place terminal progress
bar that shows every candidate being tried, the filled bar, percentage, count
and cand/s rate — all updating on one line. A live timer (`MM:SS.mmm`) runs
alongside, and when a match is found the process stops instantly and prints
`FOUND: <password> in <elapsed>`.

```
uv run pdf-recovery encrypted.pdf --mask ABCXXXXX1B --dramatic
```

## Verification (per candidate)

- ``key = MD5(pad(password,32) || /O || P(uint32 LE) || ID[0])[0:keylen]``
- revision ≥ 3: re-hash 50 more times (key stretching)
- ``/U_expected = RC4(key, PADDING)``; revision ≥ 3 adds 19 RC4 iterations
- match = ``/U_expected == /U_stored``

One MD5 + one RC4 per candidate — no stream/filter parsing needed.

## Install

```bash
uv sync          # creates .venv and installs pypdf
```

## Usage

```bash
# Full pattern search (all CPUs), resume via checkpoint file
uv run pdf-recovery encrypted.pdf

# Resume from a saved checkpoint (default: <pdf>.checkpoint.json)
uv run pdf-recovery encrypted.pdf

# Start fresh, ignore existing checkpoint
uv run pdf-recovery encrypted.pdf --no-checkpoint

# Use all 4 worker processes
uv run pdf-recovery encrypted.pdf -t 4

# Partial password memory (mask)
uv run pdf-recovery encrypted.pdf --mask ABCXXXXX1B
```

On success the recovered password is printed alone on stdout (machine-parseable)
and progress is logged to stderr. The checkpoint file is removed on success.

## Example

```bash
$ uv run pdf-recovery encrypted.pdf --mask ABCXXXXX1B --dramatic
ABCFA0000Z
```

## Files

- `src/pdf_recovery/__init__.py` — re-exports public API; keeps `main()` entry point
- `src/pdf_recovery/cli.py` — `build_parser()` and `main()` CLI
- `src/pdf_recovery/crypto.py` — PDF Standard Security Handler: `_PADDING`, `_pad_to_32`, `_rc4`, `derive_key`, `compute_user_password_value`, `verify_user_password`
- `src/pdf_recovery/pdf.py` — `read_encryption_dict()` — extracts /O, /U, /P, /R, /V, /Length, /ID
- `src/pdf_recovery/pattern.py` — pattern generator: `LETTERS`, `MIDDLE_SET`, `DIGITS`, `CANDIDATE_LEN`, `TOTAL_CANDIDATES`, `build_candidate`, `index_to_candidate`, `candidate_to_index`, `matches_pattern`, `MaskedPattern`
- `src/pdf_recovery/search.py` — `SearchResult`, `ProgressDisplay`, `search()`, `_search_dramatic()`, checkpoint helpers
- `docs/adr/0001-verify-via-u-value.md` — verification-method decision record
- `GLOSSARY.md` — domain vocabulary
