"""CLI: python -m phish_detector --url <target> [--output report.html] [--json]"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from pathlib import Path

from .analyzers.common import printable
from .orchestrator import run_all_analyzers
from .reporting.html_reporter import render_report, render_batch


def _safe_output_path(raw: str) -> Path:
    p = Path(raw).expanduser()
    if p.suffix.lower() not in (".html", ".htm"):
        raise SystemExit("error: --output must end in .html")
    parent = p.parent.resolve()
    if not parent.is_dir():                      # never mkdir -p on a caller-supplied path
        raise SystemExit(f"error: output directory does not exist: {parent}")
    target = parent / p.name
    if target.is_symlink():
        raise SystemExit(f"error: refusing to write through symlink: {target}")
    return target


def _write_text_safely(path: Path, text: str, force: bool) -> None:
    flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | (os.O_TRUNC if force else os.O_EXCL)
    try:
        fd = os.open(path, flags, 0o600)
    except FileExistsError:
        raise SystemExit(f"error: {path} exists (use --force to overwrite)")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)


def _read_urls_file(path: str) -> list[str]:
    p = Path(path)
    if not p.is_file():
        raise SystemExit(f"error: file not found: {path}")
    urls = [
        line.strip()
        for line in p.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    if not urls:
        raise SystemExit(f"error: no URLs found in {path}")
    return urls


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="phish_detector",
        description="Analyze URLs for phishing indicators across 6 vectors.",
    )
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--url", help="single target URL to analyze")
    source.add_argument("--file", help="path to a text file with one URL per line")
    parser.add_argument(
        "--output",
        help="write an HTML report to this path (single-URL mode or batch)",
    )
    parser.add_argument("--force", action="store_true", help="overwrite an existing --output file")
    parser.add_argument(
        "--json",
        action="store_true",
        help="print raw JSON to stdout instead of a human summary",
    )
    parser.add_argument(
        "-v", "--verbose", action="store_true", help="enable debug logging"
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s",
    )

    out = _safe_output_path(args.output) if args.output else None   # validate before doing any work
    urls = [args.url] if args.url else _read_urls_file(args.file)
    if not urls:
        return 2

    results = []
    exit_code = 0
    for url in urls:
        try:
            result = run_all_analyzers(url)
        except Exception as exc:  # noqa: BLE001
            print(f"error: analysis failed for {printable(url)}: {printable(str(exc))}", file=sys.stderr)
            exit_code = 1
            continue
        results.append(result)

        if args.json:
            print(json.dumps(result.to_dict(), indent=2, default=str))
        else:
            print(
                f"{result.verdict:<20} score={result.risk_score:6.2f}  "
                f"active_weight={result.active_weight:.2f}  {printable(url)}"
            )

    if out:
        html_doc = render_report(results[0]) if len(results) == 1 else render_batch(results)
        _write_text_safely(out, html_doc, args.force)
        print(f"\nHTML report written to {out}", file=sys.stderr)

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
