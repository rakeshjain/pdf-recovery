"""Command-line interface for pdf-recovery."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Optional

from pdf_recovery.crypto import verify_user_password
from pdf_recovery.pdf import read_encryption_dict
from pdf_recovery.pattern import MaskedPattern, TOTAL_CANDIDATES
from pdf_recovery.search import Color, colorize, search


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pdf-recovery",
        description="Recover a PDF user password by brute-forcing a known pattern.",
    )
    parser.add_argument("pdf", type=Path, help="Path to the encrypted PDF file")
    parser.add_argument(
        "--checkpoint",
        type=Path,
        default=None,
        help="Checkpoint file for resume (default: <pdf>.checkpoint.json)",
    )
    parser.add_argument(
        "--no-checkpoint",
        action="store_true",
        help="Start fresh and ignore any existing checkpoint",
    )
    parser.add_argument(
        "-t",
        "--threads",
        type=int,
        default=None,
        help="Number of worker processes (default: all CPUs)",
    )
    parser.add_argument(
        "--mask",
        type=str,
        default=None,
        help="Partial password mask (10 chars, X = unknown), e.g. AKHXXXXX6B",
    )
    parser.add_argument(
        "--dramatic",
        action="store_true",
        help="Show every candidate tried in an in-place progress bar (single-threaded, stops on match)",
    )
    color_group = parser.add_mutually_exclusive_group()
    color_group.add_argument(
        "--color",
        action="store_true",
        default=None,
        help="Force color output (default: auto-detect from terminal)",
    )
    color_group.add_argument(
        "--no-color",
        action="store_true",
        default=None,
        help="Disable color output",
    )
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    pdf_path: Path = args.pdf
    if not pdf_path.exists():
        print(f"error: PDF not found: {pdf_path}", file=sys.stderr)
        return 1

    try:
        o_value, u_value, permissions, id1, key_length_bits, revision = (
            read_encryption_dict(pdf_path)
        )
    except Exception as exc:  # noqa: BLE001
        print(f"error: could not read encryption dictionary: {exc}", file=sys.stderr)
        return 1

    print(
        f"encryption: revision={revision} key_length={key_length_bits} bits "
        f"permissions={permissions}",
        file=sys.stderr,
    )

    pattern = None
    total = TOTAL_CANDIDATES
    if args.mask is not None:
        pattern = MaskedPattern(args.mask)
        total = len(pattern)
        print(
            f"mask: {args.mask}  ->  {total:,} candidates in masked search space",
            file=sys.stderr,
        )
    else:
        print(f"search space: {TOTAL_CANDIDATES:,} candidates", file=sys.stderr)

    checkpoint_path = args.checkpoint
    if checkpoint_path is None:
        checkpoint_path = pdf_path.with_suffix(pdf_path.suffix + ".checkpoint.json")

    start_index = 0
    if not args.no_checkpoint:
        from pdf_recovery.search import _read_checkpoint

        saved = _read_checkpoint(checkpoint_path)
        if saved is not None:
            start_index = saved
            print(f"resuming from checkpoint index {start_index:,}", file=sys.stderr)

    color = Color(
        True if args.color else False if args.no_color else sys.stderr.isatty()
    )

    result = search(
        o_value,
        u_value,
        permissions,
        id1,
        key_length_bits,
        revision,
        start_index=start_index,
        num_processes=args.threads,
        checkpoint_path=checkpoint_path,
        pattern=pattern,
        total=total,
        dramatic=args.dramatic,
        color=color,
    )

    if result.password:
        print("\n=== PASSWORD FOUND ===", file=sys.stderr)
        print(f"password: {colorize(result.password, color.green + color.bold, color.enabled)}", file=sys.stderr)
        print(f"index: {result.index}", file=sys.stderr)
        print(f"checked: {result.checked:,}", file=sys.stderr)
        print(f"time: {result.elapsed:.3f}s", file=sys.stderr)
        print(result.password)  # machine-parseable answer on stdout
        # Remove checkpoint on success.
        try:
            if checkpoint_path.exists():
                checkpoint_path.unlink()
        except OSError:
            pass
        return 0

    print(f"\nsearch exhausted: {result.checked:,} candidates checked, no match", file=sys.stderr)
    print(f"time: {result.elapsed:.3f}s", file=sys.stderr)
    print("error: password not found in the pattern search space", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
