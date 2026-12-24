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


def commit_receipt(key, digest):
    """Replace the account's current review fingerprint, or erase it on revoke."""
    if os.name != "nt":
        if digest is not None:
            raise OSError("Personal approvals require Windows Credential Manager")
        return
    import ctypes as ct
    from ctypes import wintypes as wt

    class Credential(ct.Structure):
        _fields_ = [
            ("Flags", wt.DWORD), ("Type", wt.DWORD), ("TargetName", wt.LPWSTR),
            ("Comment", wt.LPWSTR), ("LastWritten", wt.FILETIME),
            ("CredentialBlobSize", wt.DWORD), ("CredentialBlob", ct.c_void_p),
            ("Persist", wt.DWORD), ("AttributeCount", wt.DWORD),
            ("Attributes", ct.c_void_p), ("TargetAlias", wt.LPWSTR),
            ("UserName", wt.LPWSTR),
        ]

    api = ct.WinDLL("advapi32.dll", use_last_error=True)
    target = "Mekiki/npm/v1/" + key
    generic = 1
    if digest is None:
        delete = api.CredDeleteW
        delete.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD]
        delete.restype = wt.BOOL
        if not delete(target, generic, 0) and ct.get_last_error() != 1168:
            raise ct.WinError(ct.get_last_error())
        return
    write = api.CredWriteW
    write.argtypes = [ct.POINTER(Credential), wt.DWORD]
    write.restype = wt.BOOL
    blob = ct.create_string_buffer(digest)
    record = Credential(Type=generic, TargetName=target, UserName="Mekiki",
                        Persist=2, CredentialBlobSize=len(digest),
                        CredentialBlob=ct.addressof(blob))
    if not write(ct.byref(record), 0):
        raise ct.WinError(ct.get_last_error())


def review(root, package, version, action, reason=None, confirm=None):
    name = identity(package, version)
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    log = root / (hashlib.sha256(name.encode()).hexdigest() + ".jsonl")
    last = None
    if action == "revoke":
        # Even a corrupt log must never prevent offline revocation.
        commit_receipt(log.stem, None)
    if log.is_symlink():
        raise ValueError("Review log must not be a link")
    if action == "check" and log.exists():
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
    line = json.dumps(entry, ensure_ascii=True).encode("ascii")
    if len(line) > 60000:
        raise ValueError("Review record too large")
    if action != "revoke":
        commit_receipt(log.stem, None)
    with log.open("a+b") as out:
        if out.tell():
            out.seek(-1, os.SEEK_END)
            if out.read(1) != b"\n":
                out.write(b"\n")
        out.write(line + b"\n")
        out.flush()
        os.fsync(out.fileno())
    if entry["decision"] == "approved":
        commit_receipt(log.stem, hashlib.sha256(line).digest())
    return entry


def archive_path(destination, package, version):
    identity(package, version)
    return destination / ("mekiki+" + package.replace("/", "+") + "+" + version + ".tgz")


def archive_digest(stream):
    digest = hashlib.sha512()
    total = 0
    for chunk in iter(lambda: stream.read(65536), b""):
        total += len(chunk)
        if total > 512 * 1024 * 1024:
            raise ValueError("Archive exceeds 512 MiB")
        digest.update(chunk)
    return digest.hexdigest()


def locked_file(path):
    """Allow concurrent readers, denying writers and delete opens until close."""
    if os.name != "nt":
        raise OSError("Archive locking requires Windows")
    import ctypes as ct
    import msvcrt
    from ctypes import wintypes as wt
    if path.is_symlink() or not path.is_file():
        raise ValueError("Expected a regular local archive")
    kernel = ct.WinDLL("kernel32.dll", use_last_error=True)
    create = kernel.CreateFileW
    create.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ct.c_void_p,
                       wt.DWORD, wt.DWORD, wt.HANDLE]
    create.restype = wt.HANDLE
    # GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING, OPEN_REPARSE_POINT
    handle = create(str(path), 0x80000000, 1, None, 3, 0x00200000, None)
    if handle == wt.HANDLE(-1).value:
        raise ct.WinError(ct.get_last_error())
    try:
        fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except OSError:
        kernel.CloseHandle(wt.HANDLE(handle))
        raise
    return os.fdopen(fd, "rb")


def guard(root, package, version, destination):
    target = archive_path(destination, package, version)
    with locked_file(target) as stream:
        entry = review(root, package, version, "check")
        if entry["decision"] != "approved":
            return entry
        if archive_digest(stream) != entry["report"]["npm_sha512"]:
            raise ValueError("Archive differs from approval")
        print("File locked. Use the same directory in another terminal:", file=sys.stderr)
        print("npm install --ignore-scripts ./" + target.name, file=sys.stderr)
        print("Press Enter after npm finishes to release the lock.", file=sys.stderr)
        input()
    return dict(entry, archive=str(target), lock_released=True)


def download(root, package, version, destination):
    entry = review(root, package, version, "check")
    if entry["decision"] != "approved":
        return entry
    packed = package.lstrip("@").replace("/", "-") + "-" + version + ".tgz"
    target = archive_path(destination, package, version)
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
        with archive.open("rb") as stream:
            digest = archive_digest(stream)
        if digest != entry["report"]["npm_sha512"]:
            raise ValueError("Downloaded SHA-512 differs from approval")
        current = review(root, package, version, "check")
        if (current["decision"] != "approved" or current["report"]["npm_sha512"] != digest
                or current["report"]["resolved_repo"] != entry["report"]["resolved_repo"]):
            raise ValueError("Approval changed while downloading")
        # Publish only a complete file. Never replace an existing download.
        if os.name == "nt":
            archive.rename(target)
        else:
            os.link(archive, target)
    return dict(entry, archive=str(target),
                install_command="npm install --ignore-scripts ./" + target.name,
                guard_command="python scripts/version_review.py guard " + package + " " + version)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["approve", "check", "revoke", "download", "guard"])
    parser.add_argument("package")
    parser.add_argument("version")
    parser.add_argument("--reason")
    parser.add_argument("--confirm")
    args = parser.parse_args()
    try:
        root = Path.home() / ".mekiki" / "human-reviews"
        if args.action == "guard":
            result = guard(root, args.package, args.version, Path.cwd())
        elif args.action == "download":
            result = download(root, args.package, args.version, Path.cwd())
        else:
            result = review(root, **vars(args))
    except (EOFError, OSError, ValueError, KeyError, IndexError, TypeError, subprocess.SubprocessError) as exc:
        print("Review unavailable:", exc, file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=True))
    return 0 if result["decision"] in ("approved", "revoked") else 1


if __name__ == "__main__":
    sys.exit(main())
