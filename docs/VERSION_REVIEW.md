# Version review for npm

This fork adds a local Python 3 CLI beside the read-only Mekiki server. Install
Mekiki 2026.12.8 on PATH. Run from the root of the fork.

```sh
python scripts/version_review.py approve example 1.2.3 --confirm example@1.2.3 --reason "Reviewed the missing Scorecard result"
python scripts/version_review.py check example 1.2.3
python scripts/version_review.py revoke example 1.2.3
```

Approve and check call oss_verify with the exact npm version. Only the specific
missing Scorecard warning and ten passing checks qualify. A low score, extra
warning, incomplete result, or risk flag cannot qualify. A changed repository
or tool version requires fresh approval. Check re-evaluates on demand. An
unavailable verifier cannot authorize a check. Revocation works offline.

JSON includes the independent local decision and, for online operations, the
original report. Exit 0 means the requested local decision succeeded, 1 means
no approval and 2 indicates an error. This is not an installation command.
The server recommendation, hooks and production policy remain unchanged.

Logs under ~/.mekiki/human-reviews contain account name, UTC time, package,
version, reason and check results. Treat these as private local notes. This
is a single-user workflow with no signature, multi-user authorization or
background monitoring. Serialize operations for a given package. Local users
with file access can edit the log. Do not use it as proof of identity.

## Stdio integration

The Rust server reads the last complete local record for an exact npm version
after a fresh oss_verify. It checks the tool version, package, repository and
both check sets. Actor, reason and timestamps stay local. HTTP tools do not
read this file. Record creation and revocation remain local CLI actions.
A read-only query never edits the log. Use the CLI check command to persist
invalidation. Human review is not an installation recommendation.

For a Windows GNU development build, install the stable Rust GNU toolchain,
extract LLVM-MinGW 20261215 UCRT x86_64 under the local application data
MekikiBuild directory, and fetch locked Cargo dependencies first. Run
scripts/build-review.ps1 in a child process. It does not change Rust defaults.
