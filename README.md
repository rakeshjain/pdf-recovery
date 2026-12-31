# pdf-recovery

Local PDF user-password recovery.

Recover a PDF **user (open) password** by brute-forcing a known 10-character
pattern (`^[A-Z]{3}[ABCFGHLJPT][A-Z][0-9]{4}[A-Z]$`) against the encrypted
document's stored `/U` value, using the PDF Standard Security Handler
(ISO 32000-1). Runs entirely offline — nothing leaves your machine.

[![CI](https://github.com/rakeshjain/pdf-recovery/actions/workflows/ci.yml/badge.svg)](https://github.com/rakeshjain/pdf-recovery/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/github/license/rakeshjain/pdf-recovery)](LICENSE)
[![Python >=3.11](https://img.shields.io/badge/python-%3E=3.11-blue)](pyproject.toml)

> **Authorized use only.** Recover passwords on PDFs you own or are explicitly
> authorized to test. This tool does not crack owner passwords, remove
> restrictions, or decrypt document streams.

## Contents

- [Purpose and audience](#purpose-and-audience)
- [How it works](#how-it-works)
- [Quick start](#quick-start)
- [Usage examples](#usage-examples)
- [Pattern and masks](#pattern-and-masks)
- [CLI reference](#cli-reference)
- [Verification](#verification)
- [Limitations](#limitations)
- [Documentation map](#documentation-map)
- [Contributing and license](#contributing-and-license)

## Purpose and audience

`pdf-recovery` is a command-line tool for recovering a **user (open) password**
from a locally held, Standard-encrypted PDF when the password is known to follow
a fixed pattern. It is intended for legitimate recovery and authorized security
testing, not for cracking passwords you are not entitled to recover.

## How it works

A Standard-encrypted PDF stores the user password indirectly as the `/U` value
in its `/Encrypt` dictionary. For each candidate password the tool:

1. Derives the encryption key (`MD5(pad(password,32) || /O || P(uint32 LE) ||
   ID[0])`, with key-stretching for revision >= 3).
2. Computes the expected `/U` (RC4-based, ISO 32000-1 Algorithm 4 / 5).
3. Compares it byte-for-byte with the stored `/U`.

One MD5 + one RC4 per candidate — no stream or filter parsing needed. When a
match is found, the candidate is printed to stdout (machine-parseable) and the
search stops.

The full pattern space is ~1.19 trillion candidates, so a **mask** (partial
password memory) is essential for practical use.

## Quick start

```bash
# 1. Clone and sync the uv environment
git clone https://github.com/rakeshjain/pdf-recovery.git
cd pdf-recovery
uv sync --dev

# 2. Run against an encrypted PDF you own
uv run pdf-recovery encrypted.pdf --mask AKHXXXXX6B
```

On success the recovered password is printed alone on stdout and progress is
logged to stderr. The checkpoint file (`<pdf>.checkpoint.json`) is removed on
success.

## Usage examples

```bash
# Full pattern search (all CPUs), resume via checkpoint file
uv run pdf-recovery encrypted.pdf

# Resume from a saved checkpoint
uv run pdf-recovery encrypted.pdf

# Start fresh, ignore any existing checkpoint
uv run pdf-recovery encrypted.pdf --no-checkpoint

# Use a specific number of worker processes
uv run pdf-recovery encrypted.pdf -t 4

# Partial password memory (X = unknown)
uv run pdf-recovery encrypted.pdf --mask ABCXXXXX1B --dramatic
```

Example output:

```text
encryption: revision=2 key_length=40 bits permissions=...
mask: ABCXXXXX1B  ->  260,000 candidates in masked search space
=== PASSWORD FOUND ===
password: ABCFA0000Z
index: 12345
checked: 12346
time: 0.412s
ABCFA0000Z   <- printed on stdout (machine-parseable)
```

## Pattern and masks

The master pattern is `^[A-Z]{3}[ABCFGHLJPT][A-Z][0-9]{4}[A-Z]$` — 10
characters: three uppercase letters, one of `ABCFGHLJPT`, one uppercase letter,
four digits, one uppercase letter — approximately **1.19 trillion** candidates.

If you remember some characters, pass a 10-character mask where `X` = unknown:

```
--mask ABCXXXXX1B
```

That example collapses the space to just 260,000 candidates. Fixed positions
must themselves be valid per the master pattern.

## Dramatic mode

Pass `--dramatic` for a single-threaded run with an in-place terminal progress
bar showing every candidate tried, percentage, count, cand/s rate and a live
timer (`MM:SS.mmm`). When a match is found the process stops instantly and
prints `FOUND: <password> in <elapsed>`.

```bash
uv run pdf-recovery encrypted.pdf --mask ABCXXXXX1B --dramatic
```

## CLI reference

| Option | Meaning |
|--------|---------|
| `pdf` | Path to the encrypted PDF file |
| `--checkpoint PATH` | Checkpoint file (default: `<pdf>.checkpoint.json`) |
| `--no-checkpoint` | Start fresh, ignore any existing checkpoint |
| `-t, --threads N` | Worker processes (default: all CPUs) |
| `--mask MASK` | 10-char partial password mask, `X` = unknown |
| `--dramatic` | In-place progress bar, single-threaded, stops on match |
| `--color` / `--no-color` | Force or disable color output (auto-detected) |

Exit codes: `0` password found, `1` not found or error.

## Verification

Per-candidate verification (Algorithm 4 / Algorithm 6, ISO 32000-1):

- `key = MD5(pad(password,32) || /O || P(uint32 LE) || ID[0])[0:keylen]`
- revision >= 3: re-hash 50 more times (key-stretching)
- `/U_expected = RC4(key, PADDING)`; revision >= 3 adds 19 RC4 iterations
- match = `/U_expected == /U_stored`

The test suite is self-contained: an encrypted PDF fixture is generated in
pytest's temp directory, so tests run on a fresh clone without the gitignored
`files-to-process/` fixture.

```bash
uv run pytest
```

## Limitations

- The full pattern space (~1.19 trillion) is infeasible to exhaust without a
  mask; revision >= 3 key-stretching makes it slower still.
- Recovers the **user (open) password only**; not owner passwords, restriction
  removal, or stream decryption.
- Requires `/U` to be present and correctly written (standard-mandated for
  Standard security). Non-Standard handlers or unencrypted PDFs exit non-zero.
- Checkpoint/resume is best-effort; a corrupted checkpoint is ignored and the
  search restarts from index 0.

## Documentation map

| Document | Purpose |
|----------|---------|
| `ARCHITECTURE.md` | Components, data flow, trust boundaries, tradeoffs |
| `GLOSSARY.md` | Domain vocabulary |
| `docs/adr/0001-verify-via-u-value.md` | Decision record: verify via stored `/U` value |
| `CONTRIBUTING.md` | Setup, commands, coding standards, contribution workflow |
| `SECURITY.md` | Supported versions, vulnerability reporting, security notes |
| `CHANGELOG.md` | Release history |

## Contributing and license

Conventional commits, short-lived branches merged via PR, tests alongside
features. See `CONTRIBUTING.md` for the full workflow.

MIT licensed. See `LICENSE`.
