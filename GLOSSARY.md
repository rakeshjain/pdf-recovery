# Glossary — PDF Password Recovery

**Candidate password** — A single password string tested against the encrypted PDF. Must match the pattern `^[A-Z]{3}[ABCFGHLJPT][A-Z][0-9]{4}[A-Z]$`.

**Search space** — The complete set of candidate passwords implied by the pattern. Approximately 1.19 trillion candidates.

**User password** — The PDF document open password, stored indirectly as the `/U` value in the encryption dictionary. Recovering it means finding the candidate whose derived `/U` matches the stored `/U`.

**Owner password** — The permissions password (`/O`). Not the target of recovery here.

**Encryption dictionary** — The PDF `/Encrypt` object holding `/O`, `/U`, `/P`, `/R`, `/V`, `/Length`.

**PDF standard security handler** — The built-in PDF encryption scheme (Filter `/Standard`) whose key derivation uses MD5 and RC4.

**Verification** — Cryptographic confirmation that a candidate is correct: recompute `/U` from the candidate and compare it byte-for-byte with the stored `/U`.

**Checkpoint** — A saved search index allowing the brute-force search to resume after interruption.

**Key length** — `/Length / 8` bytes; the number of bytes of the derived key compared against `/U`.
