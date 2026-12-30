# PDF Password Recovery — TODO

## Goal
Local Python program that accepts a PDF and brute-forces the user password against pattern `^[A-Z]{3}[ABCFGHLJPT][A-Z][0-9]{4}[A-Z]$`.

## Verified result
Password `AKHPC1856B` recovered from test PDF via `--mask AKHXXXXX6B --dramatic`.

## Steps — ALL DONE
- [x] Scaffold Python project (uv), add pypdf
- [x] Write GLOSSARY.md + ADR (domain-modeling skill)
- [x] Extract /Encrypt dict fields via pypdf
- [x] Implement PDF standard security handler verification (AlgV4) + RC4
- [x] Password pattern generator + index<->candidate mapping
- [x] Masked search for partial password memory
- [x] Parallel search (multiprocessing) with progress + checkpoint/resume
- [x] Dramatic in-place progress bar + ms timer, stops on match
- [x] CLI entry point (pdf-recovery script)
- [x] End-to-end validated: recovered AKHPC1856B
- [x] README + conventional commits on feat/pdf-password-recovery
- [x] GitHub repo created, PR #1 opened, mattpocock-skills setup (CLAUDE.md, docs/agents, labels)

## Retro implementation — ALL DONE
- [x] Phase 1: ruff linting + pre-commit + CI guardrails
- [x] Phase 2: test suite (tests/test_crypto.py, test_pattern.py, test_search.py) — 19 passed
- [x] Phase 3: split __init__.py into pattern.py, crypto.py, pdf.py, search.py, cli.py
- [x] Phase 4: CLAUDE.md navigation pointers
- [x] Phase 5: CLI smoke test (buffering-safe verification via test suite)
- [x] Commit + push on feat/pdf-password-recovery, update PR — merged to main (PR #1)
