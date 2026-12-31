# PDF Password Recovery — Storefront Presentation (repo-excellence)

## Goal
Improve the GitHub storefront presentation of pdf-recovery: remote metadata, README, visual identity, social preview, and release presentation — without touching application code, architecture, or public interfaces.

## Batches (all completed)
- [x] Batch A — Remote metadata: description + 8 topics via `gh repo edit` — DONE
- [x] Batch B — README: tagline, truthful badges, visual hierarchy, quick start, authorized-use boundary — DONE (merged to main via PR #6)
- [x] Batch C — Visual identity: local SVG wordmark + social preview — DONE (assets/logo.svg, assets/social-preview.svg)
- [x] Batch D — Release: published GitHub Release for `v0.1.0` — DONE
- [x] Social preview — uploaded PNG to GitHub settings — DONE (user-uploaded; `usesCustomOpenGraphImage: true` verified)

## Merge
- PR #6 merged to `main` (CI passed: lint+test success), feature branch deleted both locally and remotely.
- Local `main` synced with `origin/main`.

## Verification (all passed)
- `uv run pytest`: 19 passed
- `uv run ruff check`: clean
- `uv run ruff format --check`: clean
- `uv run mypy src/pdf_recovery`: no issues
- Both SVG files validate as well-formed XML

## Remote storefront — final state (verified via `gh repo view`)
- About description: set ("Local PDF user-password recovery tool that brute-forces a known pattern against the PDF Standard Security Handler")
- Topics: cli, iso-32000, local-only, offline, password-recovery, pdf, pdf-security, pypdf
- Default branch: main
- Release: v0.1.0 published (https://github.com/rakeshjain/pdf-recovery/releases/tag/v0.1.0)
- Social preview: CUSTOM image set (`usesCustomOpenGraphImage: true`)
- Visibility: PUBLIC (was PRIVATE at session start — I did not change this; flagged below)

## Notable flag (your decision)
Repository visibility changed from PRIVATE → PUBLIC during this session. I did not run any visibility change (standing rule: never alter visibility without approval). Please confirm whether this was intentional. If you want it back to PRIVATE, I'll need separate approval to run `gh repo edit --visibility private`.

## Working tree (not committed)
- `tasks/todo.md` — modified (this tracking file)
- `assets/social-preview.png` — untracked (user-created PNG used for the social preview upload)

Application source (`src/`) was never touched.
