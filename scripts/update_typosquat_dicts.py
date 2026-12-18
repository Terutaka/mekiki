#!/usr/bin/env python3
"""Check and refresh the popular-package dictionaries in src/typosquat.rs.

Usage:
    python3 scripts/update_typosquat_dicts.py --check
    python3 scripts/update_typosquat_dicts.py --update --dry-run
    python3 scripts/update_typosquat_dicts.py --update --ecosystems crates,npm --limit 50

PyPI and Go have no official popularity API, so their lists stay hand-curated.
Review the diff and run `cargo test` after an update: every added name widens
what the look-alike detector compares against.
"""

import argparse
import json
import os
import pathlib
import re
import sys
import tempfile
import time
import urllib.parse
import urllib.request

DEFAULT_SOURCE = pathlib.Path(__file__).resolve().parents[1] / "src" / "typosquat.rs"
ARRAYS = {
    "npm": "NPM_POPULAR",
    "pypi": "PYPI_POPULAR",
    "crates": "CRATES_POPULAR",
    "rubygems": "RUBYGEMS_POPULAR",
    "go": "GO_POPULAR",
    "packagist": "PACKAGIST_POPULAR",
    "nuget": "NUGET_POPULAR",
}
# Upstream names are written into Rust source, so only plain registry names pass.
_SIMPLE_NAME = r"[A-Za-z0-9][A-Za-z0-9._-]*"
NAME_PATTERNS = {
    "npm": re.compile(r"(@[a-z0-9~-][a-z0-9._~-]*/)?[a-z0-9~-][a-z0-9._~-]*"),
    "crates": re.compile(_SIMPLE_NAME),
    "rubygems": re.compile(_SIMPLE_NAME),
    "packagist": re.compile(r"[a-z0-9][a-z0-9._-]*/[a-z0-9][a-z0-9._-]*"),
    "nuget": re.compile(_SIMPLE_NAME),
}
MAX_NAME_LENGTH = 214
MAX_LIMIT = 500
MAX_RESPONSE_BYTES = 16 * 1024 * 1024
USER_AGENT = "oss-dictionary-updater"
NPM_QUERIES = ("javascript", "typescript", "nodejs", "react", "cli", "util")
_STRING = re.compile(r'"([^"\\\n]*)"')
_ENTRY_LINE = re.compile(r'\s*(?:"[^"\\\n]*"\s*(?:,\s*|(?=//|$)))*(?://.*)?')


class DictionaryError(Exception):
    pass


def find_array(source, name):
    """Return the match for one array; group 1 is its body."""
    pattern = rf"^const {name}: &\[&str\] = &\[[ \t]*\r?\n(.*?)^\];"
    match = re.search(pattern, source, re.MULTILINE | re.DOTALL)
    if match is None:
        raise DictionaryError(f"{name}: array not found")
    return match


def _strip_line_comment(line):
    in_string = False
    escaped = False
    for idx, ch in enumerate(line):
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        elif ch == '"':
            in_string = True
        elif ch == "/" and idx + 1 < len(line) and line[idx + 1] == "/":
            return line[:idx]
    return line


def parse_entries(body, name):
    entries = []
    for number, line in enumerate(body.splitlines(), 1):
        if _ENTRY_LINE.fullmatch(line) is None:
            raise DictionaryError(f"{name}: unsupported syntax at array line {number}: {line.strip()!r}")
        code = _strip_line_comment(line).strip()
        if code:
            entries.extend(_STRING.findall(code))
    return entries


def parse_source(source):
    return {eco: parse_entries(find_array(source, name).group(1), name) for eco, name in ARRAYS.items()}


def canonical(ecosystem, name):
    """Mirror the name equivalence used by src/typosquat.rs."""
    if ecosystem == "go":
        return name
    if ecosystem == "pypi":
        return re.sub(r"[-_.]+", "-", name.lower())
    return name.lower()


def hygiene_errors(dictionaries):
    errors = []
    for eco, entries in dictionaries.items():
        label = ARRAYS[eco]
        if not entries:
            errors.append(f"{label}: list is empty")
        seen = {}
        for entry in entries:
            if not entry.strip():
                errors.append(f"{label}: empty entry")
                continue
            if entry != entry.strip():
                errors.append(f"{label}: leading or trailing whitespace in {entry!r}")
            key = canonical(eco, entry.strip())
            if key in seen:
                errors.append(f"{label}: duplicate entry {entry!r} (matches {seen[key]!r})")
            else:
                seen[key] = entry
    return errors


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise DictionaryError(f"refusing HTTP redirect ({code}) for {req.full_url}")


_OPENER = urllib.request.build_opener(_NoRedirectHandler())


def fetch_json(url):
    if not url.startswith("https://"):
        raise DictionaryError(f"refusing non-HTTPS URL: {url}")
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    with _OPENER.open(request, timeout=30) as response:
        data = response.read(MAX_RESPONSE_BYTES + 1)
    if len(data) > MAX_RESPONSE_BYTES:
        raise DictionaryError(f"response too large: {url}")
    return json.loads(data)


def _by_downloads(counts):
    return sorted(counts, key=lambda name: (-counts[name], name))


def fetch_crates(limit):
    names = []
    for page in range(1, (limit + 99) // 100 + 1):
        if page > 1:
            time.sleep(1)  # crates.io crawler policy: at most one request per second.
        data = fetch_json(f"https://crates.io/api/v1/crates?sort=downloads&per_page=100&page={page}")
        names.extend(item["name"] for item in data["crates"])
    return names[:limit]


def fetch_npm(limit):
    # npm search has no global download ranking, so rank the union of broad keyword queries.
    counts = {}
    for keyword in NPM_QUERIES:
        query = urllib.parse.urlencode({"text": f"keywords:{keyword}", "size": 250, "popularity": "1.0"})
        for item in fetch_json(f"https://registry.npmjs.org/-/v1/search?{query}")["objects"]:
            counts[item["package"]["name"]] = item.get("downloads", {}).get("weekly", 0)
    return _by_downloads(counts)[:limit]


def fetch_rubygems(limit):
    # Search results are not ordered by downloads: collect every large gem, then sort.
    counts = {}
    for page in range(1, 41):
        query = urllib.parse.urlencode({"query": "downloads:>100000000", "page": page})
        items = fetch_json(f"https://rubygems.org/api/v1/search.json?{query}")
        if not items:
            break
        counts.update((item["name"], item["downloads"]) for item in items)
        time.sleep(0.2)
    return _by_downloads(counts)[:limit]


def fetch_packagist(limit):
    names = []
    for page in range(1, (limit + 99) // 100 + 1):
        data = fetch_json(f"https://packagist.org/explore/popular.json?per_page=100&page={page}")
        names.extend(item["name"].lower() for item in data["packages"])
    return names[:limit]


def fetch_nuget(limit):
    query = urllib.parse.urlencode({"q": "", "take": limit, "prerelease": "false", "semVerLevel": "2.0.0"})
    data = fetch_json(f"https://azuresearch-usnc.nuget.org/query?{query}")
    return [item["id"].lower() for item in data["data"]][:limit]


FETCHERS = {
    "npm": fetch_npm,
    "crates": fetch_crates,
    "rubygems": fetch_rubygems,
    "packagist": fetch_packagist,
    "nuget": fetch_nuget,
}


def valid_names(ecosystem, names):
    pattern = NAME_PATTERNS[ecosystem]
    result, seen = [], set()
    for name in names:
        if not isinstance(name, str) or len(name) > MAX_NAME_LENGTH or not pattern.fullmatch(name):
            print(f"warning: {ecosystem}: skipped unexpected name {name!r}", file=sys.stderr)
            continue
        key = canonical(ecosystem, name)
        if key not in seen:
            seen.add(key)
            result.append(name)
    return result


def rewrite_array(source, ecosystem, names, replace):
    """Append `names` to one array, or swap its whole body when `replace` is set."""
    match = find_array(source, ARRAYS[ecosystem])
    newline = "\r\n" if "\r\n" in source else "\n"
    body = "" if replace else match.group(1)
    lines = body.splitlines()
    # rustfmt keeps a trailing comma, but a hand edit may have dropped it.
    for index in range(len(lines) - 1, -1, -1):
        code = lines[index].strip()
        if code and not code.startswith("//"):
            lines[index] = re.sub(r'"(?=\s*(//.*)?$)', '",', lines[index], count=1)
            break
    lines.extend(f'    "{name}",' for name in names)
    new_body = "".join(line + newline for line in lines)
    return source[: match.start(1)] + new_body + source[match.end(1) :]


def write_atomically(path, text):
    handle, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(handle, "w", encoding="utf-8", newline="") as stream:
            stream.write(text)
        os.chmod(temporary, path.stat().st_mode)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def read_source(path):
    with open(path, encoding="utf-8", newline="") as stream:
        return stream.read()


def check(path):
    dictionaries = parse_source(read_source(path))
    for eco, entries in dictionaries.items():
        print(f"{eco}: {len(entries)}")
    errors = hygiene_errors(dictionaries)
    for error in errors:
        print(f"error: {error}", file=sys.stderr)
    return 1 if errors else 0


def update(path, ecosystems, limit, replace, dry_run):
    original_source = read_source(path)
    source = original_source
    dictionaries = parse_source(source)
    for eco in ecosystems:
        if eco not in FETCHERS:
            print(f"{eco}: no official popularity API, left unchanged")
            continue
        fetched = valid_names(eco, FETCHERS[eco](limit))
        if not fetched:
            raise DictionaryError(f"{eco}: registry returned no usable names")
        current = {canonical(eco, entry) for entry in dictionaries[eco]}
        added = [name for name in fetched if canonical(eco, name) not in current]
        if replace:
            wanted = {canonical(eco, name) for name in fetched}
            removed = [entry for entry in dictionaries[eco] if canonical(eco, entry) not in wanted]
            source = rewrite_array(source, eco, fetched, replace=True)
        else:
            removed = []
            if added:
                source = rewrite_array(source, eco, added, replace=False)
        print(f"{eco}: fetched {len(fetched)}, added {len(added)}, removed {len(removed)}")
        for name in added:
            print(f"  + {name}")
        for name in removed:
            print(f"  - {name}")

    errors = hygiene_errors(parse_source(source))
    if errors:
        raise DictionaryError("result fails hygiene checks: " + "; ".join(errors))
    if dry_run:
        print("dry run: no file written")
    elif source != original_source:
        if read_source(path) != original_source:
            raise DictionaryError(f"{path} changed on disk during update; aborting write")
        write_atomically(path, source)
        print(f"wrote {path.name}")
    else:
        print("already up to date")
    return 0


def parse_ecosystems(value):
    names = [part.strip().lower() for part in value.split(",") if part.strip()]
    unknown = [name for name in names if name not in ARRAYS]
    if unknown or not names:
        raise argparse.ArgumentTypeError(f"expected a comma-separated subset of: {', '.join(ARRAYS)}")
    return list(dict.fromkeys(names))


def parse_limit(value):
    limit = int(value)
    if not 1 <= limit <= MAX_LIMIT:
        raise argparse.ArgumentTypeError(f"must be between 1 and {MAX_LIMIT}")
    return limit


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="validate the lists without network access")
    mode.add_argument("--update", action="store_true", help="merge popular names from registry APIs")
    parser.add_argument("--source", type=pathlib.Path, default=DEFAULT_SOURCE, help="Rust file to process")
    parser.add_argument("--ecosystems", type=parse_ecosystems, help="comma-separated; default: all with an API")
    parser.add_argument("--limit", type=parse_limit, default=100, help="top names to fetch per ecosystem")
    parser.add_argument("--replace", action="store_true", help="drop entries the registry did not return")
    parser.add_argument("--dry-run", action="store_true", help="report changes without writing")
    args = parser.parse_args(argv)
    if args.check and (args.replace or args.dry_run or args.ecosystems):
        parser.error("--replace, --dry-run and --ecosystems require --update")

    try:
        if args.check:
            return check(args.source)
        return update(args.source, args.ecosystems or list(FETCHERS), args.limit, args.replace, args.dry_run)
    except (DictionaryError, OSError, ValueError, KeyError, TypeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
