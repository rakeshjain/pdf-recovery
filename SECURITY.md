# Security

## Supported versions

This is a local, offline PDF user-password recovery tool. It is not a network service and has no release lifecycle to support. Use the latest version on `main`.

## Reporting a vulnerability

There is no public bug bounty or security contact for this project. If you believe you have found a security issue, please open a private issue in the repository (GitHub "Report a vulnerability" / draft a private advisory) or contact the repository owner directly. Do not disclose the details publicly until the maintainer has had a chance to review and respond.

## Security notes

- This tool recovers a PDF **user (open) password** by brute-forcing candidates against the stored `/U` value. It does not crack owner passwords, remove restrictions, or decrypt document streams.
- No API keys, tokens, or credentials are stored in source code, configuration, or examples.
- The only dependency is `pypdf`, pinned in `uv.lock`. Review dependency advisories via `pip-audit` or GitHub Dependabot before upgrading.
- Test PDFs under `files-to-process/` are gitignored fixtures and must not be committed.
