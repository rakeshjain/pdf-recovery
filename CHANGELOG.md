# Changelog — pdf-recovery

All notable changes to this project are documented here.

Format follows [Keep a Changelog](https://keepachangelog.com/) and this project
adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed
- Test suite no longer hangs: the dramatic search test now scans a bounded
  window around the known password instead of the full 260,000-candidate mask.
- Crypto/search integration tests are self-contained: an encrypted PDF fixture
  is generated in pytest's tmp basetemp, so tests run (instead of skipping) on
  a fresh clone without the gitignored `files-to-process/` fixture.

### Changed
- CI pins `actions/checkout` and `astral-sh/setup-uv` to full commit SHAs
  instead of tags for reproducible builds.

## [0.1.0] — 2026-12-31

Initial release. Local PDF user-password recovery tool that brute-forces a
known pattern against the PDF Standard Security Handler.

### Added
- Scaffold Python project (uv), `pypdf` dependency, `uv.lock`.
- `GLOSSARY.md` + ADR-0001 (verify via stored `/U` value).
- Extract `/Encrypt` dictionary fields (`/O`, `/U`, `/P`, `/R`, `/V`,
  `/Length`, `/ID`) via pypdf.
- PDF Standard Security Handler verification (AlgV4) + RC4: `derive_key`,
  `compute_user_password_value`, `verify_user_password`.
- Password pattern generator and index<->candidate mapping for
  `^[A-Z]{3}[ABCFGHLJPT][A-Z][0-9]{4}[A-Z]$` (~1.19 trillion candidates).
- Masked search for partial password memory (`X` = unknown).
- Parallel search (multiprocessing) with checkpoint/resume.
- Dramatic in-place progress bar with ms timer, stops on match.
- CLI entry point `pdf-recovery` (`--mask`, `--dramatic`, `--color`/`--no-color`,
  `-t`/`--threads`, `--checkpoint`, `--no-checkpoint`).
- Test suite: `tests/test_crypto.py`, `tests/test_pattern.py`,
  `tests/test_search.py` (19 tests).
- README, LICENSE (MIT), SECURITY.md, `.gitignore`, `.python-version`,
  `.pre-commit-config.yaml`, CI workflow.
- Conventional commits, short-lived branches merged via PR (PR #1, #2).

[Unreleased]: https://github.com/rakeshjain/pdf-recovery/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/rakeshjain/pdf-recovery/releases/tag/v0.1.0
