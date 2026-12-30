# pdf-recovery

Local PDF user-password recovery tool.

## Agent skills

### Issue tracker

Issues are tracked as GitHub Issues (uses the `gh` CLI). See `docs/agents/issue-tracker.md`.

### Triage labels

Default triage label vocabulary. See `docs/agents/triage-labels.md`.

### Domain docs

Single-context layout (`GLOSSARY.md` + `docs/adr/` at the repo root). See `docs/agents/domain.md`.

## Key files

- `src/pdf_recovery/__init__.py` — re-exports public API; keeps `main()` entry point
- `src/pdf_recovery/cli.py` — `build_parser()` and `main()` CLI
- `src/pdf_recovery/crypto.py` — PDF Standard Security Handler: `_PADDING`, `_pad_to_32`, `_rc4`, `derive_key`, `compute_user_password_value`, `verify_user_password`
- `src/pdf_recovery/pdf.py` — `read_encryption_dict()` — extracts /O, /U, /P, /R, /V, /Length, /ID
- `src/pdf_recovery/pattern.py` — pattern generator: `LETTERS`, `MIDDLE_SET`, `DIGITS`, `CANDIDATE_LEN`, `TOTAL_CANDIDATES`, `build_candidate`, `index_to_candidate`, `candidate_to_index`, `matches_pattern`, `MaskedPattern`
- `src/pdf_recovery/search.py` — `SearchResult`, `ProgressDisplay`, `search()`, `_search_dramatic()`, checkpoint helpers
- `tests/test_crypto.py` — known-answer crypto tests
- `tests/test_pattern.py` — pattern/mask tests
- `tests/test_search.py` — search integration tests

