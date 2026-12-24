//! Display a local decision alongside the original verification, for stdio and exact npm hook checks.
use crate::verify::{VerifyReport, VerifyStatus};
use regex::Regex;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    io::{Read, Seek, SeekFrom},
    path::Path,
    sync::LazyLock,
};

const REQUIRED: [&str; 11] = [
    "existence",
    "typosquatting",
    "package_status",
    "archive_status",
    "repository_backlink",
    "slopsquatting",
    "known_vulnerabilities",
    "openssf_scorecard",
    "license",
    "install_hooks",
    "prompt_injection",
];

#[derive(Deserialize)]
struct Entry {
    name: String,
    decision: String,
    tool: String,
    report: VerifyReport,
    actor: String,
    time: String,
    reason: String,
}

fn eligible(report: &VerifyReport) -> bool {
    report
        .npm_sha512
        .as_ref()
        .is_some_and(|s| s.len() == 128 && s.bytes().all(|c| c.is_ascii_hexdigit()))
        && report.status == VerifyStatus::Warn
        && report.ecosystem == "npm"
        && report.resolved_repo.as_ref().is_some_and(|s| !s.is_empty())
        && report.risk_flags.is_empty()
        && report.checks.len() == REQUIRED.len()
        && REQUIRED.iter().all(|&name| {
            report.checks.iter().any(|c| {
                c.name == name
                    && if name == "openssf_scorecard" {
                        c.status == VerifyStatus::Warn && c.detail == "scorecard data unavailable"
                    } else {
                        c.status == VerifyStatus::Pass
                    }
            })
        })
}

fn matches(entry: &Entry, name: &str, current: &VerifyReport) -> bool {
    entry.name == name
        && entry.tool == env!("CARGO_PKG_VERSION")
        && entry.decision == "approved"
        && !entry.actor.trim().is_empty()
        && !entry.time.trim().is_empty()
        && !entry.reason.trim().is_empty()
        && entry.report.npm_sha512 == current.npm_sha512
        && entry.report.target == current.target
        && entry.report.resolved_repo == current.resolved_repo
        && eligible(&entry.report)
        && eligible(current)
}

// A partial, oversized or malformed final record must never revive an earlier approval.
fn last_entry(path: &Path) -> Option<(Entry, [u8; 32])> {
    const LIMIT: u64 = 65536;
    let meta = path.symlink_metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    let mut file = std::fs::File::open(path).ok()?;
    let offset = meta.len().saturating_sub(LIMIT);
    file.seek(SeekFrom::Start(offset)).ok()?;
    let mut tail = Vec::new();
    file.take(LIMIT + 1).read_to_end(&mut tail).ok()?;
    if tail.len() as u64 != meta.len() - offset {
        return None;
    }
    let tail = tail.strip_suffix(b"\n")?;
    let start = match tail.iter().rposition(|b| *b == b'\n') {
        Some(i) => i + 1,
        None if offset == 0 => 0,
        _ => return None,
    };
    let line = &tail[start..];
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    Some((
        serde_json::from_slice(line).ok()?,
        Sha256::digest(line).into(),
    ))
}

// The audit file is editable. Only the current line committed separately by
// the OS account can authorize a personal exception.
#[cfg(windows)]
fn receipt_matches(key: &str, digest: &[u8; 32]) -> bool {
    use windows_sys::Win32::Security::Credentials::{CRED_TYPE_GENERIC, CredFree, CredReadW};
    let target: Vec<u16> = format!("Mekiki/npm/v1/{key}\0").encode_utf16().collect();
    let mut ptr = std::ptr::null_mut();
    // SAFETY: target is NUL terminated. CredReadW returns one owned allocation
    // on success. Read the checked fixed-size blob before releasing it once.
    unsafe {
        if CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut ptr) == 0 || ptr.is_null() {
            return false;
        }
        let c = &*ptr;
        let matched = c.CredentialBlobSize == 32
            && !c.CredentialBlob.is_null()
            && std::slice::from_raw_parts(c.CredentialBlob, 32) == digest;
        CredFree(ptr.cast());
        matched
    }
}

#[cfg(not(windows))]
fn receipt_matches(_key: &str, _digest: &[u8; 32]) -> bool {
    false
}

fn decision(
    root: &Path,
    current: &VerifyReport,
    version: &str,
    trusted: impl FnOnce(&str, &[u8; 32]) -> bool,
) -> &'static str {
    static VERSION: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
        r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-([0-9A-Za-z-]+\.)*[0-9A-Za-z-]+)?$"
    ).expect("version pattern")
    });
    if !eligible(current) || !VERSION.is_match(version) {
        return "ineligible";
    }
    let name = format!("{}@{}", current.target, version);
    let key = hex::encode(Sha256::digest(name.as_bytes()));
    let path = root.join(format!("{key}.jsonl"));
    if matches!(path.try_exists(), Ok(false)) {
        return "unapproved";
    }
    let Some((entry, digest)) = last_entry(&path) else {
        return "revoked_or_invalid";
    };
    if !trusted(&key, &digest) {
        return "untrusted";
    }
    if matches(&entry, &name, current) {
        "approved"
    } else {
        "stale"
    }
}

pub(crate) fn authorized(current: &VerifyReport, version: &str) -> bool {
    effective(admin_status(current, version), status(current, version))
}

pub(super) fn effective(admin: &str, user: &str) -> bool {
    match admin {
        "approved" => true,
        "unsupported" | "unapproved" => user == "approved",
        _ => false,
    }
}

pub(crate) fn status(current: &VerifyReport, version: &str) -> &'static str {
    dirs::home_dir().map_or("unavailable", |dir| {
        decision(
            &dir.join(".mekiki/human-reviews"),
            current,
            version,
            receipt_matches,
        )
    })
}

// The machine store is deliberately independent of HOME, PATH and MCP arguments.
// Windows administrators write these records. Stdio only reads them.
pub(super) fn admin_status(current: &VerifyReport, version: &str) -> &'static str {
    if !cfg!(windows) {
        return "unsupported";
    }
    let root = Path::new(r"C:\Program Files\MekikiReviews");
    let state = decision(root, current, version, |_, _| true);
    if state == "unapproved" && !matches!(root.join("admin-only").try_exists(), Ok(false)) {
        return "administrator_required";
    }
    state
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::VerifyCheck;
    // Explicit integration test only. Use a unique test namespace, never an
    // actual review key, and remove the synthetic fingerprint before asserting.
    #[cfg(windows)]
    #[test]
    #[ignore = "requires a Windows user session and MEKIKI_TEST_PYTHON"]
    fn windows_receipt_roundtrip() {
        let python = std::env::var_os("MEKIKI_TEST_PYTHON").unwrap();
        let key = format!("test-{:032x}", rand::random::<u128>());
        let change = |mode: &str| {
            std::process::Command::new(&python)
            .args(["-c","from scripts.version_review import commit_receipt; import sys; commit_receipt(sys.argv[1], bytes(range(32)) if sys.argv[2]=='set' else None)",&key,mode])
            .status().unwrap().success()
        };
        assert!(change("set"));
        let matches = receipt_matches(&key, &std::array::from_fn(|n| n as u8));
        let altered = receipt_matches(&key, &[7; 32]);
        assert!(change("clear"));
        assert!(matches && !altered);
        assert!(!receipt_matches(&key, &std::array::from_fn(|n| n as u8)));
    }
    #[test]
    fn administrator_precedence() {
        assert!(effective("approved", "unapproved"));
        assert!(effective("unsupported", "approved"));
        assert!(effective("unapproved", "approved"));
        assert!(!effective("revoked_or_invalid", "approved"));
        assert!(!effective("stale", "approved"));
        assert!(!effective("administrator_required", "approved"));
        assert!(!effective("unapproved", "untrusted"));
        assert!(!effective("unapproved", "unapproved"));
    }
    #[test]
    fn review_preserves_report_and_requires_current_digest() {
        let mut report = VerifyReport {
            npm_sha512: Some("a".repeat(128)),
            target: "example".into(),
            ecosystem: "npm".into(),
            resolved_repo: Some("org/project".into()),
            status: VerifyStatus::Warn,
            summary: String::new(),
            risk_flags: vec![],
            checks: REQUIRED
                .iter()
                .map(|name| VerifyCheck {
                    name: name.to_string(),
                    status: if *name == "openssf_scorecard" {
                        VerifyStatus::Warn
                    } else {
                        VerifyStatus::Pass
                    },
                    detail: "scorecard data unavailable".into(),
                })
                .collect(),
        };
        let name = "example@1.0.0";
        let mut entry = Entry {
            name: name.into(),
            tool: env!("CARGO_PKG_VERSION").into(),
            report: report.clone(),
            decision: "approved".into(),
            actor: "tester".into(),
            reason: "missing data".into(),
            time: "now".into(),
        };
        assert!(matches(&entry, name, &report));
        report.npm_sha512 = Some("b".repeat(128));
        assert!(!matches(&entry, name, &report));
        report.npm_sha512 = entry.report.npm_sha512.clone();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(format!(
            "{}.jsonl",
            hex::encode(Sha256::digest(name.as_bytes()))
        ));
        let record = serde_json::json!({
            "name":name, "decision":"approved", "report":report,
            "tool":entry.tool, "actor":"tester", "time":"now", "reason":"missing"
        });
        std::fs::write(&path, format!("{record}\r\n")).unwrap();
        assert!(matches(&last_entry(&path).unwrap().0, name, &report));
        let approved: [u8; 32] = Sha256::digest(record.to_string().as_bytes()).into();
        let checked = || decision(dir.path(), &report, "1.0.0", |_, hash| hash == &approved);
        assert_eq!(checked(), "approved");
        assert_eq!(
            decision(dir.path(), &report, "1.0.0", |_, _| false),
            "untrusted"
        );
        let mut altered = record.clone();
        altered["actor"] = serde_json::json!("edited");
        std::fs::write(&path, format!("{altered}\n")).unwrap();
        assert_eq!(checked(), "untrusted");
        assert_eq!(
            decision(dir.path(), &report, "1.0.1", |_, _| true),
            "unapproved"
        );
        let other = tempfile::tempdir().unwrap();
        assert_eq!(
            decision(other.path(), &report, "1.0.0", |_, _| true),
            "unapproved"
        );
        for suffix in ["{", "{}\n", "\n"] {
            std::fs::write(&path, format!("{record}\n{suffix}")).unwrap();
            assert!(last_entry(&path).is_none());
        }
        std::fs::write(&path, format!("{}\n{record}\n", "x".repeat(70000))).unwrap();
        assert!(last_entry(&path).is_some());
        assert!(!matches(&entry, "example@1.0.1", &report));
        assert_eq!(
            serde_json::to_value(&report).unwrap()["recommended_action"],
            "review_warnings"
        );
        entry.decision = "revoked".into();
        assert!(!matches(&entry, name, &report));
        entry.decision = "approved".into();
        report.checks[6].status = VerifyStatus::Fail;
        assert!(!matches(&entry, name, &report));
        report.checks[6].status = VerifyStatus::Pass;
        report.checks[7].detail = "low score".into();
        assert!(!matches(&entry, name, &report));
    }
}
