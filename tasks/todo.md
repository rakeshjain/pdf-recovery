# PDF Password Recovery — Storefront Presentation (repo-excellence)

## Goal
Improve the GitHub storefront presentation of pdf-recovery: remote metadata, README, visual identity, and release presentation — without touching application code, architecture, or public interfaces.

## Batches (all approved)
- [x] Batch A — Remote metadata: description + topics via `gh repo edit` — DONE
- [x] Batch B — README: tagline, badges, hierarchy, quick start, authorized-use boundary — DONE
- [x] Batch C — Visual identity: local SVG wordmark + social preview — DONE (local; upload needs separate permission)
- [ ] Batch D — Release: prepare notes + publish GitHub Release from `v0.1.0` — IN PROGRESS

## Verification
- [x] ruff check / format / mypy pass
- [x] pytest passes (19 tests)
- [x] SVG assets valid XML
- [ ] Before/after remote storefront comparison (pending release)

## Notes
- Do NOT touch src/ application code.
- Do NOT fabricate badges, metrics, or screenshots.
- Homepage: left unset (no genuine URL).
- Social preview created locally; NOT uploaded (needs separate browser/settings permission).
