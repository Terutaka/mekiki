import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from scripts.version_review import CHECKS, review, eligible, identity
from scripts.version_review import download, guard, locked_file
import os
import io
import json
import hashlib


class ReviewTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        receipts = patch("scripts.version_review.commit_receipt")
        self.receipt = receipts.start()
        self.addCleanup(receipts.stop)
        self.score = dict(name="openssf_scorecard", status="Warn", detail="scorecard data unavailable")
        self.report = dict(npm_sha512=hashlib.sha512(b"archive").hexdigest(),
                           human_review=dict(version="1.2.3", administrator="unsupported", authorized=True),
                           target="@demo/core", ecosystem="npm", resolved_repo="demo/core",
                           status="Warn", recommended_action="review_warnings", risk_flags=[],
                           checks=[self.score] + [dict(name=n, status="Pass") for n in
                                                 sorted(CHECKS - {"openssf_scorecard"})])
        stub = patch("scripts.version_review.verify", return_value=("1", self.report))
        self.verify = stub.start()
        self.addCleanup(stub.stop)

    def decision(self, action="approve", version="1.2.3"):
        self.report["human_review"]["version"] = version
        entry = review(self.root, "@demo/core", version, action, "reviewed", "@demo/core@1.2.3")
        return entry["decision"]

    def test_receipt_is_bound_to_final_line_and_revoked_before_log_repair(self):
        self.decision()
        log, = self.root.glob("*.jsonl")
        line = log.read_bytes().splitlines()[-1]
        self.receipt.assert_called_with(log.stem, hashlib.sha256(line).digest())
        log.write_bytes(line + b"\\n{")
        self.assertEqual(self.decision("revoke"), "revoked")
        self.receipt.assert_called_with(log.stem, None)
        self.assertEqual(json.loads(log.read_bytes().splitlines()[-1])["decision"], "revoked")

    def test_receipt_failure_does_not_report_approval(self):
        self.receipt.side_effect = [None, OSError("unavailable")]
        with self.assertRaises(OSError):
            self.decision()
        self.report["human_review"]["authorized"] = False
        self.receipt.side_effect = None
        self.assertEqual(self.decision("check"), "unapproved")

    def test_version_and_revocation(self):
        self.assertEqual(self.decision(), "approved")
        self.assertEqual(self.decision("check", "1.2.4"), "unapproved")
        self.assertEqual(self.decision("check"), "approved")
        self.assertEqual(self.decision("revoke"), "revoked")
        self.assertEqual(self.decision("check"), "unapproved")
        self.assertEqual(self.report["recommended_action"], "review_warnings")

    @patch("scripts.version_review.subprocess.run")
    def test_download_requires_current_approval(self, run):
        def fetch(version="1.2.3"):
            self.report["human_review"]["version"] = version
            return download(self.root, "@demo/core", version, self.root)
        self.assertEqual(fetch()["decision"], "unapproved")
        self.decision()
        self.assertEqual(fetch("1.2.4")["decision"], "unapproved")
        self.decision("revoke")
        self.assertEqual(fetch()["decision"], "unapproved")
        self.decision()
        self.report["risk_flags"].append("risk")
        self.assertEqual(fetch()["decision"], "ineligible")
        run.assert_not_called()

    @patch("scripts.version_review.subprocess.run")
    def test_pack_only_exact_archive(self, run):
        self.decision()
        name = "demo-core-1.2.3.tgz"
        def pack(cmd, cwd, **kwargs):
            self.assertEqual(cmd[1:3], ["pack", "@demo/core@1.2.3"])
            self.assertIn("--ignore-scripts", cmd)
            (Path(cwd) / name).write_bytes(payload)
            return run.return_value
        payload = b"changed"
        run.side_effect = pack
        item = dict(name="@demo/core", version="1.2.4", filename=name)
        run.return_value.stdout = json.dumps([item])
        args = self.root, "@demo/core", "1.2.3", self.root
        with self.assertRaises(ValueError):
            download(*args)
        self.assertFalse((self.root / name).exists())
        item["version"] = "1.2.3"
        run.return_value.stdout = json.dumps([item])
        with self.assertRaisesRegex(ValueError, "SHA-512"):
            download(*args)
        payload = b"archive"
        result = download(*args)
        target = Path(result["archive"])
        self.assertEqual(result["install_command"], "npm install --ignore-scripts ./" + target.name)
        self.assertEqual(target.name, "mekiki+@demo+core+1.2.3.tgz")
        self.assertEqual(target.read_bytes(), b"archive")
        with self.assertRaises(FileExistsError):
            download(*args)

    @patch("builtins.input")
    @patch("scripts.version_review.locked_file")
    def test_guard_rejects_tampering_and_holds_through_prompt(self, locked, wait):
        self.decision()
        args = self.root, "@demo/core", "1.2.3", self.root
        locked.return_value = io.BytesIO(b"changed")
        with self.assertRaisesRegex(ValueError, "differs"):
            guard(*args)
        wait.assert_not_called()
        stream = io.BytesIO(b"archive")
        locked.return_value = stream
        wait.side_effect = lambda: self.assertFalse(stream.closed)
        self.assertTrue(guard(*args)["lock_released"])
        self.assertTrue(stream.closed)

    @unittest.skipUnless(os.name == "nt", "Windows file sharing")
    def test_windows_lock_blocks_writes_and_rename(self):
        path = self.root / "fixture.tgz"
        path.write_bytes(b"fixture")
        with locked_file(path) as f:
            self.assertEqual(f.read(), b"fixture")
            self.assertEqual(path.read_bytes(), b"fixture")
            with self.assertRaises(OSError):
                path.write_bytes(b"edit")
            with self.assertRaises(OSError):
                path.rename(self.root / "other.tgz")
        path.write_bytes(b"released")

    def test_advisory_invalidates_even_after_recovery(self):
        self.decision()
        self.report["checks"][1]["status"] = "Fail"
        self.assertEqual(self.decision("check"), "ineligible")
        self.report["checks"][1]["status"] = "Pass"
        self.assertEqual(self.decision("check"), "unapproved")

    def test_no_low_score_other_warnings_or_missing_checks(self):
        self.score["detail"] = "low score"
        self.assertEqual(self.decision(), "ineligible")
        self.score["detail"] = "scorecard data unavailable"
        self.report["checks"][1]["status"] = "Warn"
        self.assertEqual(self.decision(), "ineligible")
        self.report["checks"].pop(1)
        self.assertFalse(eligible(self.report, "@demo/core"))

    def test_exact_confirmation_and_version(self):
        for version in ("latest", "^1.0.0", "1.*", "01.2.3", "1.2.3-01"):
            with self.assertRaises(ValueError):
                identity("demo", version)
        with self.assertRaises(ValueError):
            self.decision("approve", "1.2.3-rc.2")

    def test_digest_and_administrator(self):
        self.decision()
        self.report["npm_sha512"] = "a" * 128
        self.assertEqual(self.decision("check"), "unapproved")
        self.report["human_review"]["administrator"] = "approved"
        self.assertEqual(self.decision("check"), "approved")
        self.report["human_review"]["administrator"] = "revoked_or_invalid"
        self.assertEqual(self.decision("check"), "administrator_blocked")

    def test_repository_changed(self):
        self.decision()
        self.report["resolved_repo"] = "other/core"
        self.assertEqual(self.decision("check"), "unapproved")

    def test_offline_does_not_return_cached_decision(self):
        self.decision()
        self.verify.side_effect = OSError()
        with self.assertRaises(OSError):
            self.decision("check")
