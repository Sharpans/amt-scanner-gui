"""Unit tests for real filesystem scanning: FileEnumerator, YaraEngine, and ScanController."""

from __future__ import annotations

import hashlib
import os
import queue
import tempfile
import unittest
from pathlib import Path

from app.controller import ScanController
from app.engine import RuleCompileError, YaraEngine
from app.files import FileEnumerator, TargetValidationError
from app.models import FileOutcome, ScanRequest, SessionState
from app.rule_loader import DEFAULT_RULE_FILE


def _drain_scan(
    controller: ScanController,
    event_q: "queue.Queue",
    term_q: "queue.Queue",
):
    controller.run()
    events = []
    while True:
        try:
            events.append(event_q.get_nowait())
        except queue.Empty:
            break
    terminal = term_q.get_nowait()
    return events, terminal


class TestRealFileScanner(unittest.TestCase):
    def test_scans_any_file_format_binary_pdf_image_and_extensionless(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            f_txt = root / "notes.txt"
            f_txt.write_text("plain text without markers", encoding="utf-8")

            # Arbitrary binary (PNG-like bytes) embedding marker
            f_bin = root / "photo.png"
            bin_bytes = b"\x89PNG\r\n\x1a\n\x00\x00COURSE_DEMO_MARKER\xff\xfe"
            f_bin.write_bytes(bin_bytes)

            # Extensionless file with second default rule marker
            f_noext = root / "README_RAW"
            f_noext.write_bytes(b"\x01\x02DEMO_ENCODED_BLOCK_PLACEHOLDER\x03")

            event_q: "queue.Queue" = queue.Queue(maxsize=128)
            term_q: "queue.Queue" = queue.Queue(maxsize=1)
            req = ScanRequest(
                session_id="real-001",
                target=str(root),
                rule_path=str(DEFAULT_RULE_FILE),
                max_bytes=1024 * 1024,
                match_timeout_sec=5,
            )
            ctrl = ScanController(req, event_q, term_q)
            events, (term_state, fatal_err) = _drain_scan(ctrl, event_q, term_q)

            self.assertEqual(term_state, SessionState.COMPLETED)
            self.assertIsNone(fatal_err)
            file_results = [payload for kind, payload in events if kind == "file"]
            by_name = {f.display_path: f for f in file_results}
            self.assertEqual(len(by_name), 3)

            self.assertEqual(by_name["notes.txt"].status, FileOutcome.NO_MATCH)
            self.assertEqual(by_name["photo.png"].status, FileOutcome.YARA_MATCH)
            self.assertEqual(by_name["photo.png"].sha256, hashlib.sha256(bin_bytes).hexdigest())
            self.assertEqual(by_name["photo.png"].rule_matches[0].rule, "CourseDemo")
            self.assertEqual(by_name["photo.png"].rule_matches[0].observations[0].offset, 10)
            self.assertEqual(by_name["README_RAW"].status, FileOutcome.YARA_MATCH)
            self.assertEqual(by_name["README_RAW"].rule_matches[0].rule, "SuspiciousScriptPatternDemo")

    def test_rejects_symlink_target_and_skips_symlink_and_oversized_children(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            real_file = root / "small.txt"
            real_file.write_text("hello", encoding="utf-8")

            link_path = root / "link_to_small.txt"
            os.symlink(real_file, link_path)

            big_file = root / "oversized.bin"
            big_file.write_bytes(b"Z" * 2048)

            # Selected symlink target itself is rejected
            with self.assertRaises(TargetValidationError):
                FileEnumerator().validate_target(str(link_path))

            # Directory scan skips symlink (SKIPPED_POLICY) and oversized file (SKIPPED_SIZE_LIMIT)
            event_q: "queue.Queue" = queue.Queue(maxsize=128)
            term_q: "queue.Queue" = queue.Queue(maxsize=1)
            req = ScanRequest(
                session_id="real-002",
                target=str(root),
                rule_path=str(DEFAULT_RULE_FILE),
                max_bytes=512,
                match_timeout_sec=5,
            )
            ctrl = ScanController(req, event_q, term_q)
            events, (term_state, _) = _drain_scan(ctrl, event_q, term_q)

            self.assertEqual(term_state, SessionState.COMPLETED)
            by_name = {p.display_path: p for k, p in events if k == "file"}
            self.assertEqual(by_name["small.txt"].status, FileOutcome.NO_MATCH)
            self.assertEqual(by_name["link_to_small.txt"].status, FileOutcome.SKIPPED_POLICY)
            self.assertEqual(by_name["oversized.bin"].status, FileOutcome.SKIPPED_SIZE_LIMIT)

    def test_builtin_yara_hex_regex_conditions_and_rejects_includes_or_malformed(self) -> None:
        engine = YaraEngine(force_builtin=True)
        with self.assertRaises(RuleCompileError):
            engine.compile_trusted('include "other.yar"\nrule R { condition: true }')
        with self.assertRaises(RuleCompileError):
            engine.compile_trusted("rule Broken { strings: $a = \"hi\" }")

        engine.compile_trusted(
            """
            rule HexAndRegex : binary test_tag {
                meta:
                    description = "Detects MZ header and suspicious token"
                strings:
                    $mz = { 4D 5A ?? 00 }
                    $re = /token_[0-9]{3}/i
                condition:
                    $mz at 0 and $re and filesize < 10KB
            }
            """
        )
        hits = engine.match_bytes(b"MZ\x90\x00hello TOKEN_123 end", timeout_sec=5)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].rule, "HexAndRegex")
        self.assertEqual(hits[0].tags, ("binary", "test_tag"))
        self.assertEqual(len(hits[0].observations), 2)
        self.assertEqual(hits[0].observations[0].evidence_id, "E1")
        self.assertEqual(hits[0].observations[0].offset, 0)

        no_hits = engine.match_bytes(b"plain bytes no header", timeout_sec=5)
        self.assertEqual(no_hits, ())

    def test_malformed_rule_file_emits_single_failed_terminal_outcome(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            bad_rule = root / "bad.yar"
            bad_rule.write_text("not valid yara syntax !!!", encoding="utf-8")
            sample = root / "a.txt"
            sample.write_text("hi", encoding="utf-8")

            event_q: "queue.Queue" = queue.Queue(maxsize=128)
            term_q: "queue.Queue" = queue.Queue(maxsize=1)
            req = ScanRequest(
                session_id="real-fail",
                target=str(sample),
                rule_path=str(bad_rule),
                max_bytes=1024,
                match_timeout_sec=5,
            )
            ctrl = ScanController(req, event_q, term_q)
            _, (term_state, fatal_err) = _drain_scan(ctrl, event_q, term_q)
            self.assertEqual(term_state, SessionState.FAILED)
            self.assertIsNotNone(fatal_err)


if __name__ == "__main__":
    unittest.main()
