# Contributing — pdf-recovery

Thanks for contributing! This is a local PDF user-password recovery tool.
Please keep changes small, focused, and consistent with the existing style.

## How to contribute

1. Fork or clone the repo. `main` is the only permanent branch and must stay
   deployable. Never commit directly to `main`.
2. Create a short-lived branch from `main`:
   - `feat/<short-description>` — new feature
   - `fix/<short-description>` — bug fix
   - `chore/<short-description>` — chore
   Branch names are lowercase and hyphen-separated.
3. Make small, focused commits using conventional commits:
   `<type>(<scope>): <subject>` (subject max 72 chars, imperative mood).
   Example: `feat(cli): add --no-checkpoint flag`.
4. Push the branch and open a pull request against `main`.
   - PR title must match the branch type and description.
   - PR description explains what and why.
5. After review and CI pass, merge to `main` via PR and delete the branch.

## Setup

This project uses [uv](https://github.com/astral-sh/uv) for Python environment
management. Python 3.11+ is required.

```bash
uv sync --dev        # create .venv and install dev dependencies
```

## Commands

```bash
uv run pytest            # run the test suite
uv run ruff check        # lint
uv run ruff format --check   # check formatting
uv run ruff format       # apply formatting
uv run mypy src/pdf_recovery # typecheck
```

## Tests

Write tests alongside features, not after. Keep functions under 50 lines.
Use meaningful variable names (no abbreviations). The test suite must run to
completion in seconds on a fresh clone — integration tests generate their own
encrypted PDF fixture, so do not depend on gitignored files under
`files-to-process/`.

## Security

- Never commit secrets, `.env` files, or credentials.
- Do not modify Ubuntu's system Python or use `--break-system-packages`.
- This tool recovers a PDF user password by brute force; only use it on PDFs
  you own or are authorized to test. See `SECURITY.md`.

## License

MIT. See `LICENSE`.
