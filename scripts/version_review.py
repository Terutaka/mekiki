"""Record a human npm review separately from Mekiki's production decision."""
import argparse
import datetime
import getpass
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

CHECKS = set("""existence typosquatting package_status archive_status
repository_backlink slopsquatting known_vulnerabilities openssf_scorecard
license install_hooks prompt_injection""".split())
NUMBER = r"(?:0|[1-9][0-9]*)"
PART = rf"(?:{NUMBER}|[0-9A-Za-z-]*[a-zA-Z-][0-9A-Za-z-]*)"


def identity(package, version):
    if not re.fullmatch(r"(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*", package):
        raise ValueError("Expected one npm package name")
    if not re.fullmatch(rf"{NUMBER}\.{NUMBER}\.{NUMBER}(?:-{PART}(?:\.{PART})*)?", version):
        raise ValueError("Expected an exact version")
    return f"{package}@{version}"


def verify(package, version):
    args = dict(target=package, version=version, ecosystem="npm")
    messages = [
        dict(id=1, method="initialize", params=dict(protocolVersion="2025-06-18",
             capabilities={}, clientInfo=dict(name="version-review", version="1"))),
        dict(method="notifications/initialized", params={}),
        dict(id=2, method="tools/call", params=dict(name="oss_verify", arguments=args)),
    ]
    data = "".join(json.dumps(dict(jsonrpc="2.0", **m)) + "\n" for m in messages)
    proc = subprocess.run(["mekiki", "mcp"], input=data, capture_output=True,
                          encoding="utf8", timeout=120, check=True)
    replies = [json.loads(line) for line in proc.stdout.splitlines()]
    init, result = [r["result"] for r in replies if "id" in r]
    server = init["serverInfo"]
    if server["name"] != "mekiki" or result.get("isError"):
        raise ValueError("Mekiki verification failed")
    return server["version"], json.loads(result["content"][0]["text"])


def eligible(report, package):
    if not re.fullmatch("[0-9a-f]{128}", report.get("npm_sha512") or ""):
        return False
    if (report["target"] != package or report["ecosystem"] != "npm"
            or not report["resolved_repo"] or report["risk_flags"] != []
            or report["status"] != "Warn" or report["recommended_action"] != "review_warnings"):
        return False
    checks = report["checks"]
    if len(checks) != len(CHECKS) or {c["name"] for c in checks} != CHECKS:
        return False
    for check in checks:
        if check["name"] == "openssf_scorecard":
            if check["status"] != "Warn" or check["detail"] != "scorecard data unavailable":
                return False
        elif check["status"] != "Pass":
            return False
    return True


def review(root, package, version, action, reason=None, confirm=None):
    name = identity(package, version)
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    log = root / (hashlib.sha256(name.encode()).hexdigest() + ".jsonl")
    last = None
    if log.exists():
        last = json.loads(log.read_text(encoding="utf8").splitlines()[-1])
        if last["name"] != name:
            raise ValueError("Review identity mismatch")
    entry = dict(name=name, actor=getpass.getuser(),
                 time=datetime.datetime.now(datetime.timezone.utc).isoformat())
    if action == "revoke":
        entry.update(decision="revoked")
    else:
        tool, report = verify(package, version)
        entry.update(tool=tool, report=report, decision="unapproved")
        policy = report.get("human_review", {})
        if eligible(report, package) and policy.get("version") == version:
            if policy.get("administrator") == "approved" and policy.get("authorized") is True:
                return dict(entry, decision="approved", authority="administrator")
            if policy.get("administrator") not in ("unsupported", "unapproved"):
                return dict(entry, decision="administrator_blocked")
            if action == "approve":
                if confirm != name or not (reason or "").strip():
                    raise ValueError("Confirm the exact package@version and provide a reason")
                entry.update(decision="approved", reason=reason)
            elif (policy.get("authorized") is True and last and last["decision"] == "approved" and last["tool"] == tool
                  and last["report"]["resolved_repo"] == report["resolved_repo"]
                  and last["report"].get("npm_sha512") == report["npm_sha512"]
                  and eligible(last["report"], package)):
                entry.update(decision="approved", reason=last["reason"], actor=last["actor"], time=last["time"])
        else:
            entry.update(decision="ineligible")
    if action == "check" and entry["decision"] == "approved":
        if json.loads(log.read_text(encoding="utf8").splitlines()[-1]) != last:
            raise ValueError("Review changed during verification")
        return entry
    with log.open("a", encoding="utf8") as out:
        out.write(json.dumps(entry, ensure_ascii=True) + "\n")
    return entry


def download(root, package, version, destination):
    entry = review(root, package, version, "check")
    if entry["decision"] != "approved":
        return entry
    packed = package.lstrip("@").replace("/", "-") + "-" + version + ".tgz"
    target = destination / ("mekiki+" + package.replace("/", "+") + "+" + version + ".tgz")
    if target.exists():
        raise FileExistsError(str(target))
    npm = "npm.cmd" if os.name == "nt" else "npm"
    with tempfile.TemporaryDirectory(dir=destination) as directory:
        proc = subprocess.run(
            [npm, "pack", entry["name"], "--ignore-scripts", "--json",
             "--registry=https://registry.npmjs.org/", "--dry-run=false"],
            cwd=directory, capture_output=True, encoding="utf8", timeout=120, check=True)
        item, = json.loads(proc.stdout)
        if (item["name"], item["version"], item["filename"]) != (package, version, packed):
            raise ValueError("Unexpected npm archive")
        archive = Path(directory) / packed
        if archive.is_symlink() or not archive.is_file():
            raise ValueError("Missing npm archive")
        if archive.stat().st_size > 512 * 1024 * 1024:
            raise ValueError("Archive exceeds 512 MiB")
        digest = hashlib.sha512()
        with archive.open("rb") as stream:
            for chunk in iter(lambda: stream.read(65536), b""):
                digest.update(chunk)
        if digest.hexdigest() != entry["report"]["npm_sha512"]:
            raise ValueError("Downloaded SHA-512 differs from approval")
        current = review(root, package, version, "check")
        if (current["decision"] != "approved" or current["report"]["npm_sha512"] != digest.hexdigest()
                or current["report"]["resolved_repo"] != entry["report"]["resolved_repo"]):
            raise ValueError("Approval changed while downloading")
        # Publish only a complete file. Never replace an existing download.
        if os.name == "nt":
            archive.rename(target)
        else:
            os.link(archive, target)
    return dict(entry, archive=str(target))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["approve", "check", "revoke", "download"])
    parser.add_argument("package")
    parser.add_argument("version")
    parser.add_argument("--reason")
    parser.add_argument("--confirm")
    args = parser.parse_args()
    try:
        root = Path.home() / ".mekiki" / "human-reviews"
        if args.action == "download":
            result = download(root, args.package, args.version, Path.cwd())
        else:
            result = review(root, **vars(args))
    except (OSError, ValueError, KeyError, IndexError, TypeError, subprocess.SubprocessError) as exc:
        print("Review unavailable:", exc, file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=True))
    return 0 if result["decision"] in ("approved", "revoked") else 1


if __name__ == "__main__":
    sys.exit(main())
