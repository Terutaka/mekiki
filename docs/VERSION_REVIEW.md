# Version review for npm

This fork adds a local Python 3 CLI beside the read-only Mekiki server. Install
the mekiki binary built from this branch on PATH. Run from the root of the fork.

```sh
python scripts/version_review.py approve example 1.2.3 --confirm example@1.2.3 --reason "Reviewed the missing Scorecard result"
python scripts/version_review.py check example 1.2.3
python scripts/version_review.py download example 1.2.3
python scripts/version_review.py guard example 1.2.3
```

Approve and check call oss_verify with the exact npm version. Only the specific
missing Scorecard warning and ten passing checks qualify. A low score, extra
warning, incomplete result, or risk flag cannot qualify. A changed repository
or tool version requires fresh approval. Check re-evaluates on demand. An
unavailable verifier cannot authorize a check. Revocation works offline.

JSON includes the independent local decision and, for online operations, the
original report. Exit 0 means the requested local decision succeeded, 1 means
no approval and 2 indicates an error. This is not an installation command.
Download requires npm on PATH. It rechecks effective approval and runs
npm pack with lifecycle scripts disabled. The archive field gives the saved
.tgz path. Existing files are never overwritten. No install is performed.

Enable this fork's hook in your client. For npm, even without --strict,
warnings require review. Normal Pass results are still allowed. The exception
requires an exact version, the same registry SHA-512, repository and tool,
and only missing Scorecard data. Old reviews without a digest must be renewed.

## Using an approval on Windows

Use the current build for both stdio and the hook. The exception is available
only for reviewed local archives. A direct registry install with warnings
remains blocked because the hook cannot inspect a future registry response.
Normal Pass results are unaffected.

1. Run approve and download above from a trusted working directory. Use
   absolute paths to the script if working outside the fork. Download returns
   install_command and guard_command. The latter assumes the fork root.
2. Run guard to open the archive with Windows read sharing only. It verifies
   the current approval and SHA-512 while holding the handle.
3. Keep guard open. Run the displayed command from the same directory in a
   second terminal with the hook enabled. For example, run
   `npm install --ignore-scripts ./mekiki+example+1.2.3.tgz`. Press Enter in
   the first terminal after npm exits. Mekiki never starts an install.
4. To withdraw a personal approval, run
   `python scripts/version_review.py revoke example 1.2.3`. This works offline.

Use the original file name. For @demo/core it is
`mekiki+@demo+core+1.2.3.tgz`. Multiple different packages may be supplied
as separate local archives in one literal npm install, i or add command.
Start a guard for each file. Registry specs, duplicate package names, extra
flags other than a leading --ignore-scripts and compound shell commands
cannot use a group approval. The archive limit is 512 MiB per file.
Without guard the hook checks bytes only at the time of the hook call.

## Trust and migration

Personal approvals require Windows Credential Manager. Reapprove previous
personal records once. The CLI stores a SHA-256 fingerprint of the latest
approved JSON line under Mekiki/npm/v1/ followed by the hash of package@version.
Offline revocation removes the fingerprint before recording revocation.
A missing or mismatched fingerprint denies the exception. There is no
file-only fallback on other platforms. Logs under ~/.mekiki/human-reviews
contain actor, UTC time, package, version, reason and results. Keep them
private. Serialize operations for the same version.

The fingerprint detects edits to the log alone. A process running as the
same Windows user may change both stores. For managed machines, an administrator
can create an empty file named admin-only under C:\Program Files\MekikiReviews
with protected ACLs. This disables personal exceptions until the administrator
removes the marker. The feature is optional and disabled by default.
An administrator can still approve an eligible request with the procedure below.
Use a trusted current directory and npm configuration. The hook does not
control other clients, filesystem changes to parent directories or transitive
dependencies fetched separately by npm.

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
Run the check as the requesting user. Independently verify the SHA-512
and set $digest to its lowercase hex value. Run the last command
from an elevated PowerShell 7.2+ terminal with the absolute request path.

```powershell
python scripts/version_review.py check example 1.2.3 | Set-Content -Encoding utf8NoBOM request.json
./scripts/admin-review.ps1 approve example 1.2.3 'Missing score only' -Repository org/example -Sha512 $digest -Request (Resolve-Path request.json).Path -WhatIf
./scripts/admin-review.ps1 approve example 1.2.3 'Missing score only' -Repository org/example -Sha512 $digest -Request 'C:\review\request.json'
```

Revoke offline with `./scripts/admin-review.ps1 revoke example 1.2.3 'Withdrawn'`.
The administrator log under C:\Program Files\MekikiReviews is readable by local
users. Only use this on systems where ordinary users cannot write that directory.
The MCP server compares the newest record against each fresh verification.
An additional warning immediately disqualifies the request for that check.
A later clean recheck can match again until explicitly revoked. No install is
performed. An administrator record for this version takes precedence.
Revoked, unreadable or stale administrator records block the exception
until a new administrator approval is issued. User revoke only cancels a
user approval. Neither record overrides new warnings or integrity failures.
