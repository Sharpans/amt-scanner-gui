"""Unit and Tkinter smoke tests for the Phase 1 visual GUI framework."""

from __future__ import annotations

import csv
import json
import os
import tempfile
import tkinter as tk
import unittest
from pathlib import Path

os.environ.setdefault("TK_SILENCE_DEPRECATION", "1")

from app.demo_data import (
    DEMO_RULE_SHA256,
    DemoAiPreviewOutcome,
    build_full_demo_scan_items,
)
from app.models import (
    AiSelectionPreference,
    ExplanationResult,
    ExplanationStatus,
    FileOutcome,
    FileResult,
    ScanRequest,
    SessionState,
)
from app.results import (
    ResultStore,
    export_snapshot_csv,
    export_snapshot_json,
    sanitize_csv_cell,
)
from app.rule_loader import DEFAULT_RULE_FILE, inspect_rule_file
from app.ui import MainWindow


class TestRuleLoader(unittest.TestCase):
    def test_default_rule_file_detected_and_hashed(self) -> None:
        summary = inspect_rule_file(DEFAULT_RULE_FILE)
        self.assertTrue(summary.exists)
        self.assertTrue(summary.readable)
        self.assertEqual(summary.rule_count, 2)
        self.assertIn("CourseDemo", summary.rule_names)
        self.assertIn("SuspiciousScriptPatternDemo", summary.rule_names)
        self.assertIsNotNone(summary.sha256)
        self.assertEqual(len(summary.sha256 or ""), 64)
        self.assertFalse(summary.has_disallowed_includes)

    def test_appending_new_rule_is_detected_on_reload(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            rule_file = Path(tmpdir) / "custom.yar"
            rule_file.write_text(
                'rule FirstRule { strings: $a = "A" condition: $a }\n',
                encoding="utf-8",
            )
            before = inspect_rule_file(rule_file)
            self.assertEqual(before.rule_names, ("FirstRule",))

            # User appends a second rule directly to the same file
            with rule_file.open("a", encoding="utf-8") as fh:
                fh.write('\nrule SecondRule { strings: $b = "B" condition: $b }\n')

            after = inspect_rule_file(rule_file)
            self.assertEqual(after.rule_names, ("FirstRule", "SecondRule"))
            self.assertNotEqual(before.sha256, after.sha256)


class TestResultStoreAndExport(unittest.TestCase):
    def _make_completed_store(self) -> ResultStore:
        store = ResultStore()
        req = ScanRequest(
            session_id="sess-001",
            target="/demo/target",
            rule_path=str(DEFAULT_RULE_FILE),
            max_bytes=32 * 1024 * 1024,
            match_timeout_sec=5,
        )
        store.start_session(req, rule_sha256=DEMO_RULE_SHA256, demo_mode=True)
        files, traversals = build_full_demo_scan_items()
        for item in files:
            store.record_discovered(item.display_path)
            store.append_file(item)
        for terr in traversals:
            store.append_traversal(terr)
        store.set_state(SessionState.COMPLETED)
        return store

    def test_progress_accounting_separates_traversal_errors(self) -> None:
        store = self._make_completed_store()
        counters = store.counters()
        self.assertEqual(counters.discovered, 8)
        self.assertEqual(counters.processed, 8)
        self.assertEqual(counters.matches, 2)
        self.assertEqual(counters.errors, 3)
        self.assertEqual(counters.skipped, 2)
        self.assertEqual(counters.cancelled, 0)
        self.assertEqual(counters.traversal_errors, 1)

    def test_stale_explanation_rejected_and_rule_outcome_never_changed(self) -> None:
        store = self._make_completed_store()
        pending = ExplanationResult(
            request_id="req-1",
            session_id="sess-001",
            result_id="res-001",
            status=ExplanationStatus.PENDING,
            model_id="CustomModel",
            timestamp="2026-01-01T00:00:00+00:00",
        )
        self.assertTrue(store.register_explanation_request("res-001", "req-1", pending))

        stale_req = ExplanationResult(
            request_id="req-old",
            session_id="sess-001",
            result_id="res-001",
            status=ExplanationStatus.COMPLETED,
            model_id="CustomModel",
            timestamp="2026-01-01T00:00:01+00:00",
        )
        self.assertFalse(store.apply_explanation(stale_req))

        stale_session = ExplanationResult(
            request_id="req-1",
            session_id="sess-old",
            result_id="res-001",
            status=ExplanationStatus.COMPLETED,
            model_id="CustomModel",
            timestamp="2026-01-01T00:00:01+00:00",
        )
        self.assertFalse(store.apply_explanation(stale_session))

        failed_exp = ExplanationResult(
            request_id="req-1",
            session_id="sess-001",
            result_id="res-001",
            status=ExplanationStatus.UNAVAILABLE,
            model_id="CustomModel",
            timestamp="2026-01-01T00:00:02+00:00",
            status_detail="Offline",
        )
        self.assertTrue(store.apply_explanation(failed_exp))
        self.assertFalse(store.has_active_explanation())
        self.assertEqual(store.get_file("res-001").status, FileOutcome.YARA_MATCH)  # type: ignore[union-attr]

    def test_export_requires_finalized_session_and_no_active_explanation(self) -> None:
        store = self._make_completed_store()
        store.set_state(SessionState.SCANNING)
        with tempfile.TemporaryDirectory() as tmpdir:
            with self.assertRaises(ValueError):
                export_snapshot_json(store.snapshot(), Path(tmpdir) / "out.json")

            store.set_state(SessionState.COMPLETED)
            pending = ExplanationResult(
                request_id="req-1",
                session_id="sess-001",
                result_id="res-001",
                status=ExplanationStatus.RUNNING,
                model_id="CustomModel",
                timestamp="2026-01-01T00:00:00+00:00",
            )
            store.register_explanation_request("res-001", "req-1", pending)
            with self.assertRaises(ValueError):
                export_snapshot_json(store.snapshot(), Path(tmpdir) / "out.json")

            store.invalidate_active_explanations(mark_cancelled=True)
            json_path = Path(tmpdir) / "report.json"
            export_snapshot_json(store.snapshot(), json_path)
            data = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(data["session"]["state"], "COMPLETED")
            self.assertFalse(data["aiConfiguration"]["integrationConnected"])
            self.assertEqual(len(data["traversalErrors"]), 1)
            self.assertEqual(
                data["results"][0]["advisoryExplanation"]["status"],
                "CANCELLED",
            )

    def test_csv_formula_injection_defense(self) -> None:
        self.assertEqual(sanitize_csv_cell("=CMD|' /C calc'!A0"), "'=CMD|' /C calc'!A0")
        self.assertEqual(sanitize_csv_cell("+1+1"), "'+1+1")
        self.assertEqual(sanitize_csv_cell("-2+3"), "'-2+3")
        self.assertEqual(sanitize_csv_cell("@SUM(A1:A2)"), "'@SUM(A1:A2)")
        self.assertEqual(sanitize_csv_cell("safe-file.txt"), "safe-file.txt")

        store = ResultStore()
        req = ScanRequest(
            session_id="sess-csv",
            target="/demo",
            rule_path=str(DEFAULT_RULE_FILE),
            max_bytes=1024,
            match_timeout_sec=5,
        )
        store.start_session(req, rule_sha256=DEMO_RULE_SHA256)
        store.record_discovered("=malicious_formula.txt")
        store.append_file(
            FileResult(
                result_id="r1",
                display_path="=malicious_formula.txt",
                status=FileOutcome.NO_MATCH,
                byte_count=10,
                timestamp="2026-01-01T00:00:00+00:00",
            )
        )
        store.set_state(SessionState.COMPLETED)

        with tempfile.TemporaryDirectory() as tmpdir:
            csv_path = Path(tmpdir) / "summary.csv"
            export_snapshot_csv(store.snapshot(), csv_path)
            with csv_path.open("r", encoding="utf-8") as fh:
                rows = list(csv.reader(fh))
            self.assertEqual(rows[1][1], "'=malicious_formula.txt")
            self.assertEqual(rows[1][8], "DISABLED")


class TestMainWindowSmoke(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tmpdir.name)
        (self.tmp_path / "alert-sample.txt").write_text(
            "prefix data COURSE_DEMO_MARKER suffix", encoding="utf-8"
        )
        (self.tmp_path / "ordinary.bin").write_bytes(b"\x89PNG\r\n\x1a\nnormal binary bytes")

        self.root = tk.Tk()
        self.root.withdraw()
        self.win = MainWindow(self.root)
        self.root.update_idletasks()

    def tearDown(self) -> None:
        self.win.on_close()
        self.tmpdir.cleanup()

    def _run_real_scan_to_completion(self) -> None:
        self.win.target_var.set(str(self.tmp_path))
        self.win.start_scan()
        for _ in range(100):
            self.win.poll_events()
            if self.win.store.state.is_finalized:
                break
            self.root.after(20)
            self.root.update()
        self.assertEqual(self.win.store.state, SessionState.COMPLETED)

    def test_initial_state_and_default_rule_binding(self) -> None:
        # Clean IDLE startup with zero preloaded demo files
        self.assertEqual(self.win.store.state, SessionState.IDLE)
        self.assertEqual(len(self.win.tree.get_children()), 0)
        self.assertEqual(self.win.target_var.get(), "")
        self.assertEqual(self.win.kpi_scanned_var.get(), "0 / 0")
        self.assertIn("default_rules.yar", self.win.rule_status_var.get())
        self.assertIn("2 rules detected", self.win.rule_status_var.get())
        self.assertFalse(self.win.store.ai_preference.enabled)
        self.assertEqual(self.win.ai_status_var.get(), "DISABLED")
        self.assertEqual(str(self.win.btn_explain["state"]), "disabled")
        self.assertEqual(str(self.win.btn_export_json["state"]), "disabled")

        # Real scan completes and enables export
        self._run_real_scan_to_completion()
        self.assertEqual(len(self.win.tree.get_children()), 2)
        self.assertEqual(self.win.kpi_scanned_var.get(), "2 / 2")
        self.assertEqual(self.win.kpi_alerts_var.get(), "1")
        self.assertEqual(str(self.win.btn_export_json["state"]), "normal")

    def test_enable_ai_controls_only_for_yara_match(self) -> None:
        self._run_real_scan_to_completion()
        snap = self.win.store.snapshot()
        match_id = next(f.result_id for f in snap.file_results if f.status == FileOutcome.YARA_MATCH)
        nomatch_id = next(f.result_id for f in snap.file_results if f.status == FileOutcome.NO_MATCH)

        self.win.ai_enabled_var.set(True)
        self.win._on_ai_toggle_clicked()
        self.assertTrue(self.win.store.ai_preference.enabled)
        self.assertEqual(str(self.win.btn_explain["state"]), "normal")

        self.win.tree.selection_set(nomatch_id)
        self.win._on_row_selected(None)
        self.assertEqual(str(self.win.btn_explain["state"]), "disabled")

        self.win.tree.selection_set(match_id)
        self.win._on_row_selected(None)
        self.assertEqual(str(self.win.btn_explain["state"]), "normal")

    def test_scan_locks_controls_and_cancellation_finalizes(self) -> None:
        # Create enough files to observe active scan + cancellation cleanly
        for idx in range(25):
            (self.tmp_path / f"extra_{idx:02d}.dat").write_bytes(b"hello world " * 200)

        self.win.target_var.set(str(self.tmp_path))
        self.win.start_scan()
        self.assertTrue(self.win.store.state.is_active)
        self.assertEqual(str(self.win.btn_start["state"]), "disabled")
        self.assertEqual(str(self.win.btn_cancel_scan["state"]), "normal")
        self.assertEqual(str(self.win.btn_export_json["state"]), "disabled")

        self.win.cancel_scan()
        for _ in range(100):
            self.win.poll_events()
            if self.win.store.state.is_finalized:
                break
            self.root.after(20)
            self.root.update()

        self.assertIn(self.win.store.state, (SessionState.CANCELLED, SessionState.COMPLETED))
        self.assertEqual(str(self.win.btn_start["state"]), "normal")
        self.assertEqual(str(self.win.btn_export_json["state"]), "normal")

    def test_explanation_lifecycle_and_layout_switch(self) -> None:
        self._run_real_scan_to_completion()
        self.win.show_template_fallback()
        self.assertEqual(self.win.ai_status_var.get(), "COMPLETED")
        self.assertEqual(str(self.win.btn_export_json["state"]), "normal")

        # Switch Split <-> Stacked (Figure 3) layout
        self.win.layout_mode_var.set("stacked")
        self.win._rebuild_workspace_layout()
        self.assertEqual(self.win.ai_status_var.get(), "COMPLETED")


if __name__ == "__main__":
    unittest.main()
