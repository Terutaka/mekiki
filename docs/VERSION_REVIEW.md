# Version review for npm

This fork adds a local Python 3 CLI beside the read-only Mekiki server. Install
Mekiki 2026.12.8 on PATH. Run from the root of the fork.

```sh
python scripts/version_review.py approve example 1.2.3 --confirm example@1.2.3 --reason "Reviewed the missing Scorecard result"
python scripts/version_review.py check example 1.2.3
python scripts/version_review.py download example 1.2.3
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
Download requires npm on PATH. It rechecks the user approval and runs
npm pack with lifecycle scripts disabled. The archive field gives the saved
.tgz path. Existing files are never overwritten. No install is performed.

Use the hook binary built from this branch. A single literal command such as
`npm install example@1.2.3` (also i or add) rechecks the version and user
approval before allowing the missing Scorecard warning in strict mode.
Ranges, extra arguments, compound commands and other warnings get no exception.
The original report and registry policy blocks remain intact. Local .tgz
paths are outside this hook's package checks. Approval identifies a registry
package and version, not the contents of a local file. Only use with a trusted
local account and registry. A process with write access to the user's review
log can grant this exception.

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
invalidation. The MCP recommendation remains unchanged.

For a Windows GNU development build, install the stable Rust GNU toolchain,
extract LLVM-MinGW 20261215 UCRT x86_64 under the local application data
MekikiBuild directory, and fetch locked Cargo dependencies first. Run
scripts/build-review.ps1 in a child process. It does not change Rust defaults.

## Windows administrator records

The user review and administrator review have separate stores and decisions.
On a Windows host with the default protected Program Files ACL, an administrator
can review a request from a non-elevated CLI check. Inspect the package, version,
repository and checks independently. A request is user-controlled input.
Use a trusted copy of the script. Keep reasons free of confidential data.
Run the first two commands as the requesting user, then the last command
from an elevated PowerShell 7.2+ terminal with the absolute request path.

```powershell
python scripts/version_review.py check example 1.2.3 | Set-Content -Encoding utf8NoBOM request.json
./scripts/admin-review.ps1 approve example 1.2.3 'Missing score only' -Repository org/example -Request (Resolve-Path request.json).Path -WhatIf
./scripts/admin-review.ps1 approve example 1.2.3 'Missing score only' -Repository org/example -Request 'C:\review\request.json'
```

Revoke offline with `./scripts/admin-review.ps1 revoke example 1.2.3 'Withdrawn'`.
The administrator log under C:\Program Files\MekikiReviews is readable by local
users. Only use this on systems where ordinary users cannot write that directory.
The MCP server compares the newest record against each fresh verification.
An additional warning immediately disqualifies the request for that check.
A later clean recheck can match again until explicitly revoked. No install is
performed. Administrator records are advisory only.
