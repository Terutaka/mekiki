#!/usr/bin/env python3
"""Render the Homebrew formula from the template and release checksums.

Usage:
    python3 scripts/render_homebrew_formula.py --version 1.2.3 SHA256SUMS.txt
    python3 scripts/render_homebrew_formula.py --version v1.2.3 SHA256SUMS.txt \\
        --output ../homebrew-tap/Formula/mekiki.rb

The formula is printed to stdout unless --output is given.
"""

import argparse
import pathlib
import re
import sys

DEFAULT_TEMPLATE = pathlib.Path(__file__).resolve().parents[1] / "packaging" / "homebrew" / "mekiki.rb.tmpl"
TARGETS = {
    "SHA256_DARWIN_ARM64": "aarch64-apple-darwin",
    "SHA256_LINUX_X86_64": "x86_64-unknown-linux-gnu",
    "SHA256_LINUX_ARM64": "aarch64-unknown-linux-gnu",
}


class RenderError(Exception):
    pass


def parse_checksums(text):
    """Map archive file names to digests from `sha256sum` output."""
    checksums = {}
    for line in text.splitlines():
        fields = line.split()
        if not fields:
            continue
        if len(fields) != 2:
            raise RenderError(f"malformed checksum line: {line!r}")
        digest, name = fields[0].lower(), fields[1].lstrip("*").rsplit("/", 1)[-1]
        if checksums.setdefault(name, digest) != digest:
            raise RenderError(f"conflicting checksums for {name}")
    return checksums


def render(template, version, checksums):
    version = version.removeprefix("v")
    if not re.fullmatch(r"\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?", version):
        raise RenderError(f"invalid version: {version!r}")
    values = {"VERSION": version}
    for placeholder, target in TARGETS.items():
        archive = f"mekiki-v{version}-{target}.tar.gz"
        digest = checksums.get(archive)
        if digest is None:
            raise RenderError(f"missing checksum for {archive}")
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise RenderError(f"invalid SHA-256 digest for {archive}: {digest!r}")
        values[placeholder] = digest
    for placeholder, value in values.items():
        token = "{{" + placeholder + "}}"
        if token not in template:
            raise RenderError(f"template lacks {token}")
        template = template.replace(token, value)
    unresolved = sorted(set(re.findall(r"\{\{[^}\n]*\}?\}?", template)))
    if unresolved:
        raise RenderError(f"unresolved placeholders: {', '.join(unresolved)}")
    if "{{" in template or "}}" in template:
        raise RenderError("unmatched template delimiter remaining after render")
    return template


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("checksums", type=pathlib.Path, help="release SHA256SUMS.txt")
    parser.add_argument("--version", required=True, help="release version, with or without a leading v")
    parser.add_argument("--template", type=pathlib.Path, default=DEFAULT_TEMPLATE)
    parser.add_argument("--output", type=pathlib.Path, help="write here, e.g. Formula/mekiki.rb")
    args = parser.parse_args(argv)

    try:
        formula = render(
            args.template.read_text(encoding="utf-8"),
            args.version,
            parse_checksums(args.checksums.read_text(encoding="utf-8")),
        )
        if args.output is None:
            sys.stdout.write(formula)
        else:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(formula, encoding="utf-8", newline="\n")
    except (RenderError, OSError, UnicodeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
