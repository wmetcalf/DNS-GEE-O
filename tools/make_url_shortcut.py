#!/usr/bin/env python3
"""Generate a Windows .url Internet Shortcut file in UTF-16LE (wide) format."""

import argparse
import sys
from pathlib import Path


def build_url_file(url: str, icon_file: str | None = None, icon_index: int | None = None, bom: bool = False) -> bytes:
    lines = ["[InternetShortcut]", f"URL={url}"]
    if icon_file:
        lines.append(f"IconFile={icon_file}")
        lines.append(f"IconIndex={icon_index if icon_index is not None else 0}")
    text = "\r\n".join(lines) + "\r\n"
    payload = text.encode("utf-16-le")
    return b"\xff\xfe" + payload if bom else payload


def main() -> int:
    p = argparse.ArgumentParser(description="Create a wide (UTF-16LE) .url Internet Shortcut.")
    p.add_argument("url", help="Target URL, e.g. https://example.com/")
    p.add_argument("-o", "--output", required=True, help="Output .url path")
    p.add_argument("--icon-file", help="Optional IconFile= path")
    p.add_argument("--icon-index", type=int, help="Optional IconIndex= value (default 0 if --icon-file set)")
    p.add_argument("--bom", action="store_true", help="Prepend a UTF-16LE BOM (Windows doesn't require it)")
    args = p.parse_args()

    out = Path(args.output)
    if out.suffix.lower() != ".url":
        print(f"warning: output {out} does not end in .url", file=sys.stderr)

    data = build_url_file(args.url, args.icon_file, args.icon_index, bom=args.bom)
    out.write_bytes(data)
    print(f"wrote {len(data)} bytes to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
